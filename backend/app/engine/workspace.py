"""Workspace éphémère et jetable par scan + clone sécurisé (dans un conteneur)."""

from __future__ import annotations

import base64
import os
import shutil
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path

from app.core.config import get_settings
from app.engine.runner import ContainerRunner, ContainerSpec, Mount, RunnerError
from app.engine.url_validation import ValidatedRepo, is_commit_sha

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "dist", "build", "vendor"}


@dataclass
class Workspace:
    scan_id: uuid.UUID
    root: Path  # /workspaces/<scan_id> (vu par le worker)

    @property
    def src(self) -> Path:
        return self.root / "src"

    @property
    def container_root(self) -> str:
        """Chemin du workspace tel que vu par les conteneurs (même volume monté sur /workspaces)."""
        return f"/workspaces/{self.scan_id}"

    @property
    def container_src(self) -> str:
        return f"{self.container_root}/src"

    def mount(self, read_only: bool = True) -> Mount:
        s = get_settings()
        if s.workspace_mount_type == "bind":
            return Mount(
                source=str(Path(s.workspace_root).resolve()), target="/workspaces", read_only=read_only, kind="bind"
            )
        return Mount(source=s.workspace_volume, target="/workspaces", read_only=read_only)

    def container_path(self, path: Path) -> str:
        return f"{self.container_src}/{path.relative_to(self.src).as_posix()}".rstrip("/.")


def create_workspace(scan_id: uuid.UUID) -> Workspace:
    root = Path(get_settings().workspace_root) / str(scan_id)
    root.mkdir(mode=0o750, parents=True, exist_ok=False)
    return Workspace(scan_id=scan_id, root=root)


def destroy_workspace(ws: Workspace) -> None:
    def _onerror(func, path, _exc):  # type: ignore[no-untyped-def]
        os.chmod(path, stat.S_IWUSR | stat.S_IRUSR | stat.S_IXUSR)
        func(path)

    if ws.root.exists():
        shutil.rmtree(ws.root, onexc=_onerror)


def git_clone_args(repo: ValidatedRepo, ref: str | None, dest: str) -> list[str]:
    """Arguments `git` durcis : protocoles restreints, pas de hooks, pas de redirection, IP épinglée."""
    cfg = [
        "-c",
        "protocol.allow=never",
        "-c",
        f"protocol.{repo.scheme}.allow=always",
        "-c",
        "http.followRedirects=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.symlinks=false",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "submodule.recurse=false",
        "-c",
        "credential.helper=",
        "-c",
        "advice.detachedHead=false",
        "-c",
        "transfer.fsckObjects=true",
    ]
    if repo.scheme == "https":
        # Anti DNS-rebinding : curl utilise l'adresse validée lors de la soumission.
        cfg += ["-c", f"http.curloptResolve={repo.host}:{repo.port}:{repo.resolved_ips[0]}"]
    args = [*cfg, "clone", "--depth", "1", "--single-branch", "--no-tags", "--filter=blob:limit=20m"]
    if ref and not is_commit_sha(ref):
        args += ["--branch", ref]
    args += ["--", repo.url, dest]
    return args


AUTH_FAILURE_MARKERS = (
    "could not read Username",
    "Authentication failed",
    "Repository not found",
    "returned error: 401",
    "returned error: 403",
    "returned error: 404",
)


def github_auth_env(repo: ValidatedRepo, token: str | None) -> dict[str, str]:
    """En-tête d'authentification pour un dépôt privé GitHub, limité à https://github.com/ (via l'environnement
    de git : rien n'est écrit dans .git/config ni dans l'URL, donc rien n'est visible des scanners)."""
    if not token or repo.scheme != "https" or repo.host != "github.com" or repo.port != 443:
        return {}
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
        "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {basic}",
    }


def clone_error(stderr: str, token: str | None) -> RunnerError:
    text = stderr.strip()
    if token:
        text = text.replace(token, "***")
    if any(m in text for m in AUTH_FAILURE_MARKERS):
        hint = (
            "le jeton d'accès ne couvre pas ce dépôt"
            if token
            else "aucun jeton d'accès configuré pour les dépôts privés"
        )
        return RunnerError(
            f"dépôt privé ou introuvable : accès refusé ({hint}) — voir docs/REMEDIATION.md, « Dépôts privés »"
        )
    return RunnerError(f"git clone failed: {text[-500:]}")


def clone_repository(runner: ContainerRunner, ws: Workspace, repo: ValidatedRepo, ref: str | None) -> str | None:
    """Clone shallow dans le workspace ; renvoie le SHA du commit analysé."""
    s = get_settings()
    token = s.github_clone_token.get_secret_value().strip() if s.github_clone_token else None
    env = {"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "HOME": "/tmp", "GIT_ALLOW_PROTOCOL": repo.scheme}
    env |= github_auth_env(repo, token)
    result = runner.run(
        ContainerSpec(
            image=s.image_git,
            entrypoint=["git"],
            args=git_clone_args(repo, ref, ws.container_src),
            mounts=[ws.mount(read_only=False)],
            env=env,
            timeout=300,
            tool="git-clone",
            mem_limit="1g",
        )
    )
    if result.exit_code != 0:
        raise clone_error(result.stderr, token)
    if is_commit_sha(ref):
        fetch = runner.run(
            ContainerSpec(
                image=s.image_git,
                entrypoint=["git"],
                tool="git-checkout",
                env=env,
                timeout=300,
                mounts=[ws.mount(read_only=False)],
                workdir=ws.container_src,
                args=[
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "protocol.allow=never",
                    "-c",
                    f"protocol.{repo.scheme}.allow=always",
                    "fetch",
                    "--depth",
                    "1",
                    "origin",
                    ref or "",
                ],
            )
        )
        if fetch.exit_code != 0:
            raise RunnerError("git fetch of commit failed")
        runner.run(
            ContainerSpec(
                image=s.image_git,
                entrypoint=["git"],
                tool="git-checkout",
                env=env,
                mounts=[ws.mount(read_only=False)],
                workdir=ws.container_src,
                args=["-c", "core.hooksPath=/dev/null", "checkout", "--detach", "FETCH_HEAD"],
            )
        )
    head = runner.run(
        ContainerSpec(
            image=s.image_git,
            entrypoint=["git"],
            tool="git-rev-parse",
            env=env,
            mounts=[ws.mount()],
            workdir=ws.container_src,
            network="none",
            args=["-c", f"safe.directory={ws.container_src}", "rev-parse", "HEAD"],
        )
    )
    sha = head.stdout.strip()
    enforce_size_limit(ws)
    return sha if len(sha) == 40 else None


def enforce_size_limit(ws: Workspace) -> None:
    limit = get_settings().max_repo_size_mb * 1024 * 1024
    total = 0
    for dirpath, _dirs, files in os.walk(ws.src):
        for f in files:
            p = Path(dirpath) / f
            if not p.is_symlink():
                total += p.stat().st_size
                if total > limit:
                    raise RunnerError("repository exceeds size limit")

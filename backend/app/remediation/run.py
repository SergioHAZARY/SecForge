"""Exécution d'une correction automatique dans GitHub Actions (workflow scan-executor.yml).

    SECFORGE_FIX_TOKEN=… python -m app.remediation.run --api https://… --remediation-id UUID

Étapes : réclamer la demande (OIDC) -> cloner le dépôt GitHub -> appliquer les correcteurs -> commit sur une
branche `secforge/fix-…` -> push -> Pull Request -> rapport à l'API. Le jeton (secret GitHub
SECFORGE_FIX_TOKEN, fine-grained : Contents + Pull requests en écriture sur VOS dépôts) n'est jamais
journalisé ni transmis à l'API ; il passe à git par un en-tête HTTP, pas dans l'URL.
"""

from __future__ import annotations

import argparse
import base64
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from app.core.config import get_settings
from app.engine.remote_exec import ExecutorClient
from app.engine.url_validation import validate_repo_url
from app.remediation import fixers
from app.remediation.planner import FixKind

GITHUB_REPO_RE = re.compile(
    r"^https://github\.com/(?P<owner>[A-Za-z0-9-]{1,39})/(?P<repo>[A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$"
)
GIT_IDENTITY = {
    "GIT_AUTHOR_NAME": "SecForge",
    "GIT_AUTHOR_EMAIL": "secforge@users.noreply.github.com",
    "GIT_COMMITTER_NAME": "SecForge",
    "GIT_COMMITTER_EMAIL": "secforge@users.noreply.github.com",
}

Runner = Callable[[list[str], Path | None], tuple[int, str]]


class RemediationError(RuntimeError):
    pass


def run_cmd(
    args: list[str], cwd: Path | None = None, env: dict[str, str] | None = None, timeout: int = 600
) -> tuple[int, str]:
    proc = subprocess.run(
        args,
        cwd=cwd,
        env={**os.environ, **(env or {}), "GIT_TERMINAL_PROMPT": "0"},
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


class GitHubRepo:
    """Opérations git + API GitHub sur le dépôt analysé, avec le jeton de correction."""

    def __init__(
        self, url: str, token: str, http: httpx.Client | None = None, runner: Callable[..., tuple[int, str]] = run_cmd
    ):
        m = GITHUB_REPO_RE.match(url)
        if not m:
            raise RemediationError("seuls les dépôts https://github.com/<owner>/<repo> sont corrigeables")
        self.owner, self.name = m["owner"], m["repo"]
        self.token = token
        self.run = runner
        self.http = http or httpx.Client(timeout=30)
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        self._git_auth = ["-c", f"http.https://github.com/.extraheader=AUTHORIZATION: basic {basic}"]

    @property
    def slug(self) -> str:
        return f"{self.owner}/{self.name}"

    def scrub(self, text: str) -> str:
        """Retire le jeton (et sa forme encodée) de tout message."""
        basic = base64.b64encode(f"x-access-token:{self.token}".encode()).decode()
        return text.replace(self.token, "***").replace(basic, "***")

    def _api(self, method: str, path: str, **kw: Any) -> httpx.Response:
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        return self.http.request(method, f"https://api.github.com/repos/{self.slug}{path}", headers=headers, **kw)

    def default_branch(self) -> str:
        resp = self._api("GET", "")
        if resp.status_code != 200:
            raise RemediationError(f"dépôt inaccessible avec le jeton de correction (HTTP {resp.status_code})")
        return str(resp.json()["default_branch"])

    def git(self, args: list[str], cwd: Path | None = None, auth: bool = False) -> str:
        cmd = [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.https.allow=always",
        ]
        cmd += (self._git_auth if auth else []) + args
        code, out = self.run(cmd, cwd, GIT_IDENTITY)
        if code != 0:
            raise RemediationError(self.scrub(f"git {args[0]} a échoué : {out.strip()[-300:]}"))
        return out

    def clone(self, branch: str, dest: Path) -> None:
        self.git(
            ["clone", "--depth", "1", "--branch", branch, "--", f"https://github.com/{self.slug}.git", str(dest)],
            auth=True,
        )

    def push(self, workdir: Path, branch: str) -> None:
        self.git(["push", "origin", f"HEAD:refs/heads/{branch}"], cwd=workdir, auth=True)

    def open_pr(self, branch: str, base: str, title: str, body: str) -> str:
        resp = self._api("POST", "/pulls", json={"title": title, "head": branch, "base": base, "body": body})
        if resp.status_code not in (200, 201):
            raise RemediationError(f"création de la Pull Request refusée (HTTP {resp.status_code})")
        return str(resp.json()["html_url"])


def resolve_action_sha(slug: str, ref: str, runner: Callable[..., tuple[int, str]] = run_cmd) -> str | None:
    """SHA du commit d'un tag/branche d'une action publique (tag annoté : on prend le commit pointé)."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", slug) or not re.fullmatch(r"[A-Za-z0-9_.\-/]+", ref):
        return None
    code, out = runner(
        [
            "git",
            "ls-remote",
            "--",
            f"https://github.com/{slug}.git",
            f"refs/tags/{ref}",
            f"refs/tags/{ref}^{{}}",
            f"refs/heads/{ref}",
        ],
        None,
    )
    if code != 0:
        return None
    refs: dict[str, str] = {}
    for line in out.splitlines():
        if "\t" in line:
            sha, name = line.split("\t", 1)
            refs[name.strip()] = sha.strip()
    return refs.get(f"refs/tags/{ref}^{{}}") or refs.get(f"refs/tags/{ref}") or refs.get(f"refs/heads/{ref}")


def npm_in_container(folder: Path, runner: Callable[..., tuple[int, str]] = run_cmd) -> tuple[int, str]:
    """npm audit fix dans un conteneur Node, sans scripts du dépôt, lockfile uniquement."""
    uid = f"{os.getuid()}:{os.getgid()}" if hasattr(os, "getuid") else "1000:1000"
    return runner(
        [
            "docker",
            "run",
            "--rm",
            "--user",
            uid,
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "-e",
            "HOME=/tmp",
            "-e",
            "npm_config_ignore_scripts=true",
            "-e",
            "npm_config_update_notifier=false",
            "-v",
            f"{folder}:/w",
            "-w",
            "/w",
            get_settings().image_npm,
            "npm",
            "audit",
            "fix",
            "--package-lock-only",
            "--ignore-scripts",
            "--no-fund",
        ],
        None,
    )


def apply_fixes(
    workdir: Path, items: list[dict[str, Any]], resolve: fixers.Resolver, npm: fixers.NpmRunner
) -> fixers.Outcome:
    out = fixers.Outcome()
    groups: dict[str, list[dict[str, Any]]] = {}
    for item in items:
        groups.setdefault(item["kind"], []).append(item)
    fixers.pin_actions(workdir, groups.get(FixKind.gha_pin, []), resolve, out)
    fixers.add_dependabot_cooldown(workdir, groups.get(FixKind.dependabot_cooldown, []), out)
    fixers.pin_requirements(workdir, groups.get(FixKind.pip_pin, []), out)
    fixers.npm_audit_fix(workdir, groups.get(FixKind.npm_audit_fix, []), npm, out)
    for kind, kind_items in groups.items():
        if kind not in set(FixKind):
            for item in kind_items:
                out.skip(item, "type de correctif inconnu")
    return out


def pr_body(outcome: fixers.Outcome, scan_url: str | None) -> str:
    lines = [
        "## Corrections automatiques SecForge",
        "",
        "Correctifs mécaniques proposés à partir des findings de l'analyse.",
    ]
    if scan_url:
        lines.append(f"Analyse : {scan_url}")
    lines += ["", "### Appliqués"] + [f"- `{a['kind']}` — {a['detail']}" for a in outcome.applied]
    if outcome.skipped:
        lines += ["", "### Non appliqués"] + [f"- `{s['kind']}` — {s['reason']}" for s in outcome.skipped]
    lines += ["", "> À relire avant fusion : SecForge n'exécute aucun script du dépôt et ne fusionne jamais lui-même."]
    return "\n".join(lines)


def remediate(
    claim: dict[str, Any],
    token: str,
    workdir_root: Path,
    repo_factory: Callable[[str, str], GitHubRepo] = GitHubRepo,
    resolve: fixers.Resolver = resolve_action_sha,
    npm: fixers.NpmRunner = npm_in_container,
) -> dict[str, Any]:
    """Traite une demande réclamée ; renvoie le rapport destiné à l'API (jamais d'exception non rattrapée)."""
    rid = str(claim["id"])
    repo: GitHubRepo | None = None
    try:
        validate_repo_url(claim["repo_url"])  # anti-SSRF, comme pour un scan
        repo = repo_factory(claim["repo_url"], token)
        base = repo.default_branch()
        workdir = workdir_root / "repo"
        repo.clone(base, workdir)
        outcome = apply_fixes(workdir, list(claim.get("items") or []), resolve, npm)
        summary = {"applied": outcome.applied, "skipped": outcome.skipped}
        if not repo.git(["status", "--porcelain"], cwd=workdir).strip():
            return {"status": "no_changes", "summary": summary}
        branch = f"secforge/fix-{rid[:8]}"
        repo.git(["checkout", "-b", branch], cwd=workdir)
        repo.git(["add", "-A"], cwd=workdir)
        repo.git(
            ["commit", "-m", f"fix(security): {len(outcome.applied)} correction(s) automatique(s) SecForge"],
            cwd=workdir,
        )
        repo.push(workdir, branch)
        title = f"SecForge : {len(outcome.applied)} correction(s) de sécurité"
        pr_url = repo.open_pr(branch, base, title, pr_body(outcome, claim.get("scan_url")))
        return {"status": "completed", "branch": branch, "pr_url": pr_url, "summary": summary}
    except (RemediationError, OSError, ValueError, httpx.HTTPError, subprocess.TimeoutExpired) as exc:
        message = f"{type(exc).__name__}: {exc}"
        return {"status": "failed", "error": (repo.scrub(message) if repo else message.replace(token, "***"))[:1000]}


def main() -> None:
    parser = argparse.ArgumentParser(description="Correction automatique SecForge (GitHub Actions)")
    parser.add_argument("--api", required=True)
    parser.add_argument("--remediation-id", required=True)
    args = parser.parse_args()
    rid = str(uuid.UUID(args.remediation_id))
    client = ExecutorClient(args.api, get_settings().executor_oidc_audience)
    client.wait_ready()
    claim = client.remediation_claim(rid)
    if not claim:
        print("demande déjà traitée ou inexistante")
        return
    token = os.environ.get("SECFORGE_FIX_TOKEN", "").strip()
    if not token:
        client.remediation_result(
            rid, {"status": "failed", "error": "secret GitHub SECFORGE_FIX_TOKEN absent : voir docs/REMEDIATION.md"}
        )
        sys.exit(1)
    root = Path(tempfile.mkdtemp(prefix="secforge-fix-"))
    try:
        report = remediate(claim, token, root)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    client.remediation_result(rid, report)
    print(f"correction {rid}: {report['status']}")
    sys.exit(0 if report["status"] != "failed" else 1)


if __name__ == "__main__":
    main()

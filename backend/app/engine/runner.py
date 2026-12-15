"""Exécution des outils dans des conteneurs éphémères et durcis.

Le worker ne parle jamais directement à la socket Docker : il passe par un proxy filtrant
(docker-socket-proxy). Chaque conteneur scanner est :
- non privilégié, sans capability, `no-new-privileges`, FS racine en lecture seule (+ tmpfs) ;
- limité en mémoire / CPU / PIDs, avec un délai maximal ;
- attaché au seul réseau « scanners » (sortie Internet, aucun service interne joignable) ;
- monté sur le volume de workspaces en lecture seule (sauf l'étape de clone).
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

from app.core.config import get_settings

log = logging.getLogger("secforge.runner")


@dataclass
class Mount:
    source: str  # nom de volume Docker ou chemin hôte
    target: str
    read_only: bool = True
    kind: str = "volume"  # volume | bind


@dataclass
class ContainerSpec:
    image: str
    args: list[str]
    mounts: list[Mount] = field(default_factory=list)
    workdir: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    network: str | None = None  # None => réseau « scanners » ; "none" => aucun réseau
    user: str = "65532:65532"
    timeout: int | None = None
    mem_limit: str = "2g"
    read_only_rootfs: bool = True
    entrypoint: list[str] | None = None
    tool: str = ""


@dataclass
class RunResult:
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False


class ContainerRunner(Protocol):
    def run(self, spec: ContainerSpec) -> RunResult: ...


class RunnerError(RuntimeError):
    pass


class DockerRunner:
    """Implémentation via le SDK Docker (DOCKER_HOST pointe sur le proxy de socket)."""

    def __init__(self, base_url: str | None = None):
        import docker  # import paresseux : inutile en test

        settings = get_settings()
        self.settings = settings
        url = base_url or settings.docker_host
        self.client = docker.DockerClient(base_url=url) if url else docker.from_env()

    def _ensure_image(self, image: str) -> None:
        import docker.errors

        try:
            self.client.images.get(image)
        except docker.errors.ImageNotFound:
            log.info("pull image", extra={"event": "image_pull"})
            self.client.images.pull(image)

    def run(self, spec: ContainerSpec) -> RunResult:
        import requests
        from docker.types import Mount as DockerMount

        s = self.settings
        self._ensure_image(spec.image)
        mounts = [
            DockerMount(target=m.target, source=m.source, type=m.kind, read_only=m.read_only) for m in spec.mounts
        ]
        network = s.scanner_network if spec.network is None else spec.network
        started = time.monotonic()
        container = self.client.containers.create(
            spec.image,
            command=spec.args,
            entrypoint=spec.entrypoint,
            user=spec.user,
            working_dir=spec.workdir,
            environment=spec.env,
            mounts=mounts,
            network_mode=network,
            read_only=spec.read_only_rootfs,
            tmpfs={"/tmp": "rw,noexec,nosuid,size=1g"},  # noqa: S108 (tmpfs isolé du conteneur)
            cap_drop=["ALL"],
            security_opt=["no-new-privileges:true"],
            mem_limit=spec.mem_limit,
            memswap_limit=spec.mem_limit,
            nano_cpus=2_000_000_000,
            pids_limit=512,
            labels={"secforge.role": "scanner", "secforge.tool": spec.tool},
            detach=True,
        )
        timed_out = False
        try:
            container.start()
            try:
                result = container.wait(timeout=spec.timeout or s.scan_timeout_seconds)
                exit_code = int(result.get("StatusCode", 1))
            except (requests.exceptions.ReadTimeout, requests.exceptions.ConnectionError):
                timed_out = True
                exit_code = 124
                container.kill()
            stdout = container.logs(stdout=True, stderr=False).decode("utf-8", "replace")
            stderr = container.logs(stdout=False, stderr=True).decode("utf-8", "replace")
        finally:
            container.remove(force=True)
        return RunResult(exit_code, stdout, stderr[-8000:], int((time.monotonic() - started) * 1000), timed_out)


class FakeRunner:
    """Runner de test : renvoie des sorties pré-enregistrées par outil (fixtures)."""

    def __init__(self, outputs: dict[str, RunResult | Callable[[ContainerSpec], RunResult]] | None = None):
        self.outputs = outputs or {}
        self.calls: list[ContainerSpec] = []

    def run(self, spec: ContainerSpec) -> RunResult:
        self.calls.append(spec)
        out = self.outputs.get(spec.tool)
        if out is None:
            return RunResult(0, "", "", 1)
        return out(spec) if callable(out) else out


def build_runner() -> ContainerRunner:
    kind = get_settings().runner
    if kind == "docker":
        return DockerRunner()
    if kind == "kubernetes":
        from app.engine.runner_k8s import KubernetesRunner

        return KubernetesRunner()
    return FakeRunner()

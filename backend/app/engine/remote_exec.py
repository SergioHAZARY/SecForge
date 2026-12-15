"""Exécuteur de scans pour GitHub Actions (workflow `scan-executor.yml`).

    python -m app.engine.remote_exec --api https://secforge-api.vercel.app [--scan-id UUID] [--maintenance]

Il obtient un jeton OIDC GitHub (audience SecForge) pour chaque appel, réclame les scans en file, les exécute
avec le moteur habituel (clone durci + scanners dans des conteneurs Docker sur le runner éphémère), puis
renvoie le résultat compressé. Les journaux d'un dépôt public étant visibles de tous, rien d'identifiant
(URL du dépôt analysé, findings) n'y est écrit : seulement l'identifiant du scan et des compteurs.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

import httpx

from app.core.config import get_settings
from app.engine import remote
from app.engine.orchestrator import run_pipeline
from app.engine.runner import ContainerRunner, DockerRunner
from app.engine.url_validation import validate_ref, validate_repo_url
from app.engine.workspace import clone_repository, create_workspace


def oidc_token(audience: str) -> str:
    """Jeton OIDC du job courant (nécessite `permissions: id-token: write`)."""
    url = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL")
    bearer = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not url or not bearer:
        raise RuntimeError("OIDC indisponible : ce programme doit tourner dans GitHub Actions avec id-token: write")
    sep = "&" if "?" in url else "?"
    request = urllib.request.Request(  # noqa: S310 (URL fournie par le runner GitHub, en https)
        f"{url}{sep}audience={urllib.parse.quote(audience)}", headers={"Authorization": f"Bearer {bearer}"}
    )
    with urllib.request.urlopen(request, timeout=15) as resp:  # noqa: S310
        return str(json.load(resp)["value"])


class ExecutorClient:
    def __init__(self, api: str, audience: str, token_provider: Any = oidc_token, client: httpx.Client | None = None):
        if not api.startswith("https://") and not api.startswith("http://localhost"):
            raise ValueError("l'URL de l'API doit être en HTTPS")
        self.root = api.rstrip("/")
        self.base = self.root + get_settings().api_prefix + "/executor"
        self.audience = audience
        self.token_provider = token_provider
        self.http = client or httpx.Client(timeout=120)

    def _headers(self, **extra: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token_provider(self.audience)}", **extra}

    def wait_ready(self, timeout: float = 240, interval: float = 5, sleep: Any = time.sleep) -> None:
        """Réveille l'API si l'hébergeur l'a mise en veille (page 503 « waking up ») et attend /healthz.

        Le réveil n'est déclenché que par une requête de type navigation : on s'annonce comme un navigateur.
        """
        headers = {"Accept": "text/html,application/xhtml+xml,*/*;q=0.8", "User-Agent": "Mozilla/5.0 SecForge-executor"}
        deadline = time.monotonic() + timeout
        while True:
            try:
                resp = self.http.get(f"{self.root}/healthz", headers=headers)
                if resp.status_code == 200 and resp.headers.get("content-type", "").startswith("application/json"):
                    return
            except httpx.HTTPError:
                pass
            if time.monotonic() >= deadline:
                raise RuntimeError("API injoignable (toujours en veille ?)")
            sleep(interval)

    def claim(self, scan_id: str | None, limit: int = 2) -> list[dict[str, Any]]:
        body: dict[str, Any] = {"limit": limit}
        if scan_id:
            body["scan_id"] = scan_id
        resp = self.http.post(f"{self.base}/claim", json=body, headers=self._headers())
        resp.raise_for_status()
        return list(resp.json())

    def result(self, scan_id: str, blob: bytes) -> None:
        resp = self.http.post(
            f"{self.base}/scans/{scan_id}/result",
            content=blob,
            headers=self._headers(**{"Content-Type": "application/gzip"}),
        )
        resp.raise_for_status()

    def fail(self, scan_id: str, error: str) -> None:
        resp = self.http.post(
            f"{self.base}/scans/{scan_id}/fail", json={"error": error[:2000]}, headers=self._headers()
        )
        resp.raise_for_status()

    def remediation_claim(self, remediation_id: str) -> dict[str, Any] | None:
        resp = self.http.post(
            f"{self.base}/remediations/claim", json={"remediation_id": remediation_id}, headers=self._headers()
        )
        resp.raise_for_status()
        data = resp.json()
        return dict(data) if data else None

    def remediation_result(self, remediation_id: str, payload: dict[str, Any]) -> None:
        resp = self.http.post(
            f"{self.base}/remediations/{remediation_id}/result", json=payload, headers=self._headers()
        )
        resp.raise_for_status()

    def maintenance(self) -> dict[str, Any]:
        resp = self.http.post(f"{self.base}/maintenance", headers=self._headers())
        resp.raise_for_status()
        return dict(resp.json())


def _prepare_settings(root: Path) -> None:
    s = get_settings()
    s.workspace_root = str(root)
    s.workspace_mount_type = "bind"
    s.scanner_network = "bridge"
    # Cache Trivy en dossier hôte accessible à l'UID 65532 des scanners (partagé entre les scans du job).
    cache = root.parent / "secforge-trivy-cache"
    cache.mkdir(exist_ok=True)
    cache.chmod(0o777)
    s.trivy_cache_volume = str(cache)


async def execute_claimed(item: dict[str, Any], client: ExecutorClient, runner: ContainerRunner) -> bool:
    scan_id = str(item["scan_id"])
    root = Path(tempfile.mkdtemp(prefix="secforge-exec-"))
    root.chmod(0o777)  # les conteneurs d'outils tournent en UID 65532
    _prepare_settings(root)
    try:
        repo = await asyncio.to_thread(validate_repo_url, item["repo_url"])  # anti-SSRF, ici aussi
        ref = validate_ref(item.get("ref"))
        ws = await asyncio.to_thread(create_workspace, uuid.UUID(scan_id))
        ws.root.chmod(0o777)
        commit_sha = await asyncio.to_thread(clone_repository, runner, ws, repo, ref)
        result = await run_pipeline(ws, runner)
        blob = remote.encode(result, commit_sha)
        await asyncio.to_thread(client.result, scan_id, blob)
        ok_tools = sum(1 for r in result.tool_runs if r.status == "success")
        print(f"scan {scan_id}: {len(result.findings)} findings, {ok_tools}/{len(result.tool_runs)} outils OK")
        return True
    except Exception as exc:  # noqa: BLE001 — tout échec doit être signalé, sinon le scan reste « running »
        # Message d'erreur court et sans URL : il est stocké en base et affiché à l'utilisateur.
        message = f"{type(exc).__name__}: {str(exc)[:300]}"
        print(f"scan {scan_id}: échec ({type(exc).__name__})", file=sys.stderr)
        try:
            await asyncio.to_thread(client.fail, scan_id, message)
        except httpx.HTTPError:
            print(f"scan {scan_id}: impossible de signaler l'échec", file=sys.stderr)
        return False
    finally:
        shutil.rmtree(root, ignore_errors=True)


async def run(args: argparse.Namespace, client: ExecutorClient, runner: ContainerRunner | None = None) -> int:
    await asyncio.to_thread(client.wait_ready)
    if args.maintenance:
        report = await asyncio.to_thread(client.maintenance)
        print(f"maintenance : {report}")
    claimed = await asyncio.to_thread(client.claim, args.scan_id, args.limit)
    if not claimed:
        print("aucun scan en attente")
        return 0
    runner = runner or DockerRunner()
    results = [await execute_claimed(item, client, runner) for item in claimed]
    return 0 if all(results) else 1


def main() -> None:
    parser = argparse.ArgumentParser(description="Exécuteur de scans SecForge (GitHub Actions)")
    parser.add_argument("--api", required=True, help="URL publique de l'API SecForge (https)")
    parser.add_argument("--scan-id", default=None)
    parser.add_argument("--limit", type=int, default=2)
    parser.add_argument("--maintenance", action="store_true", help="règles SOC à fenêtre + scans abandonnés")
    args = parser.parse_args()
    if args.scan_id:
        uuid.UUID(args.scan_id)  # validation stricte de l'entrée du workflow
    client = ExecutorClient(args.api, get_settings().executor_oidc_audience)
    sys.exit(asyncio.run(run(args, client)))


if __name__ == "__main__":
    main()

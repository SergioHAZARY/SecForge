"""Mise en file des scans.

- `queue` (auto-hébergé) : job arq exécuté par le worker, ou exécution « inline » (tests, démo) ;
- `github` (serverless, ex. Vercel) : le scan reste « queued » en base ; le workflow GitHub Actions
  `scan-executor.yml` le réclame. Si un jeton de déclenchement est configuré, le workflow est lancé
  immédiatement (workflow_dispatch) ; sinon son cron le prend en charge en quelques minutes.
"""

from __future__ import annotations

import logging
import uuid

import httpx

from app.core.config import Settings, get_settings

log = logging.getLogger("secforge.queue")
_pool = None


async def _get_pool():  # type: ignore[no-untyped-def]
    global _pool
    if _pool is None:
        from arq.connections import RedisSettings, create_pool

        _pool = await create_pool(RedisSettings.from_dsn(get_settings().redis_url))
    return _pool


async def dispatch_github(scan_id: uuid.UUID, settings: Settings, client: httpx.AsyncClient | None = None) -> bool:
    """Déclenche le workflow exécuteur pour un scan ; un échec n'est pas bloquant (le cron rattrape)."""
    return await dispatch_workflow({"scan_id": str(scan_id)}, settings, client)


async def dispatch_workflow(
    inputs: dict[str, str], settings: Settings, client: httpx.AsyncClient | None = None
) -> bool:
    """workflow_dispatch du workflow exécuteur avec les entrées données."""
    if settings.github_dispatch_token is None:
        return False
    url = (
        f"https://api.github.com/repos/{settings.executor_repository}"
        f"/actions/workflows/{settings.executor_workflow}/dispatches"
    )
    headers = {
        "Authorization": f"Bearer {settings.github_dispatch_token.get_secret_value()}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    payload = {"ref": settings.executor_ref, "inputs": inputs}
    owns_client = client is None
    client = client or httpx.AsyncClient(timeout=10)
    try:
        resp = await client.post(url, json=payload, headers=headers)
        ok = resp.status_code == 204
        if not ok:
            log.warning("workflow dispatch refused", extra={"event": "dispatch_failed", "status": resp.status_code})
        return ok
    except httpx.HTTPError as exc:
        log.warning("workflow dispatch error", extra={"event": "dispatch_failed", "error": type(exc).__name__})
        return False
    finally:
        if owns_client:
            await client.aclose()


async def enqueue_scan(scan_id: uuid.UUID) -> None:
    settings = get_settings()
    if settings.executor == "github":
        await dispatch_github(scan_id, settings)
        return
    if settings.inline_jobs:
        from app.engine.service import execute_scan

        await execute_scan(scan_id)
        return
    pool = await _get_pool()
    await pool.enqueue_job("run_scan", str(scan_id), _job_id=f"scan:{scan_id}")

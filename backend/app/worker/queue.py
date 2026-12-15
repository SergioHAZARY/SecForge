"""Mise en file des scans (arq) ; mode « inline » pour les tests et la démo sans worker."""

from __future__ import annotations

import uuid

from app.core.config import get_settings

_pool = None


async def _get_pool():  # type: ignore[no-untyped-def]
    global _pool
    if _pool is None:
        from arq.connections import RedisSettings, create_pool

        _pool = await create_pool(RedisSettings.from_dsn(get_settings().redis_url))
    return _pool


async def enqueue_scan(scan_id: uuid.UUID) -> None:
    if get_settings().inline_jobs:
        from app.engine.service import execute_scan

        await execute_scan(scan_id)
        return
    pool = await _get_pool()
    await pool.enqueue_job("run_scan", str(scan_id), _job_id=f"scan:{scan_id}")

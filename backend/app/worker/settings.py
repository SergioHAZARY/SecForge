"""Worker arq : exécution asynchrone des scans + corrélation SOC périodique."""

from __future__ import annotations

import logging
import uuid
from typing import Any, ClassVar

from arq import cron
from arq.connections import RedisSettings

from app.core.config import get_settings
from app.core.logging import setup_logging

log = logging.getLogger("secforge.worker")


async def run_scan(ctx: dict[str, Any], scan_id: str) -> str:
    from app.engine.service import execute_scan

    await execute_scan(uuid.UUID(scan_id))
    return scan_id


async def soc_correlate(ctx: dict[str, Any]) -> int:
    """Applique les règles à fenêtre (brute force, scan de ports, beaconing) sur les événements récents."""
    from app.db.session import get_sessionmaker
    from app.soc.service import run_window_rules

    async with get_sessionmaker()() as session:
        created = await run_window_rules(session)
        await session.commit()
    return created


async def startup(ctx: dict[str, Any]) -> None:
    setup_logging(get_settings().log_level)
    log.info("worker started", extra={"event": "worker_started"})


class WorkerSettings:
    functions: ClassVar[list[Any]] = [run_scan]
    cron_jobs: ClassVar[list[Any]] = [cron(soc_correlate, second={0}, run_at_startup=True)]
    on_startup = startup
    redis_settings = RedisSettings.from_dsn(get_settings().redis_url)
    max_jobs = 4
    job_timeout = get_settings().scan_timeout_seconds * 2
    keep_result = 3600
    health_check_interval = 30

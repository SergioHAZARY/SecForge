"""HEALTHCHECK du worker (image distroless : pas de shell) : vérifie le battement arq dans Redis."""

from __future__ import annotations

import asyncio
import sys

from arq.connections import RedisSettings, create_pool

from app.core.config import get_settings


async def _check() -> int:
    pool = await create_pool(RedisSettings.from_dsn(get_settings().redis_url))
    try:
        value = await pool.get("arq:queue:health-check")
        return 0 if value else 1
    finally:
        await pool.aclose()


if __name__ == "__main__":
    sys.exit(asyncio.run(_check()))

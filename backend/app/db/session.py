"""Moteur et sessions asynchrones."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from functools import lru_cache
from typing import Any

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.config import get_settings


def engine_kwargs(url: str, pgbouncer: bool) -> dict[str, Any]:
    """Options du moteur selon la cible : SQLite (tests), PostgreSQL direct, ou pooler en mode transaction."""
    if url.startswith("sqlite"):
        return {}
    if pgbouncer:
        # Un pooler en mode transaction ne garantit pas la même connexion serveur d'une requête à l'autre :
        # requêtes préparées nommées aléatoirement et jamais mises en cache, aucun pool côté client.
        return {
            "poolclass": NullPool,
            "connect_args": {
                "statement_cache_size": 0,
                "prepared_statement_cache_size": 0,
                "prepared_statement_name_func": lambda: f"__asyncpg_{uuid.uuid4().hex}__",
            },
        }
    return {"pool_pre_ping": True}


@lru_cache
def get_engine() -> AsyncEngine:
    s = get_settings()
    return create_async_engine(s.database_url, **engine_kwargs(s.database_url, s.database_pgbouncer))


@lru_cache
def get_sessionmaker() -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(get_engine(), expire_on_commit=False)


async def get_session() -> AsyncIterator[AsyncSession]:
    async with get_sessionmaker()() as session:
        yield session

"""Environnement Alembic asynchrone."""

from __future__ import annotations

import asyncio
import os

from alembic import context
from sqlalchemy.ext.asyncio import create_async_engine

import app.models  # noqa: F401  (enregistre les tables)
from app.core.config import normalize_database_url
from app.db.base import Base
from app.db.session import engine_kwargs

config = context.config
target_metadata = Base.metadata


def _url() -> str:
    url = os.environ.get("SECFORGE_DATABASE_URL")
    if not url:
        raise RuntimeError("SECFORGE_DATABASE_URL est requis pour les migrations")
    return normalize_database_url(url)


def run_migrations_offline() -> None:
    context.configure(url=_url(), target_metadata=target_metadata, literal_binds=True, render_as_batch=True)
    with context.begin_transaction():
        context.run_migrations()


def _do_run(connection) -> None:  # type: ignore[no-untyped-def]
    context.configure(connection=connection, target_metadata=target_metadata, render_as_batch=True)
    with context.begin_transaction():
        context.run_migrations()


async def run_migrations_online() -> None:
    url = _url()
    pgbouncer = os.environ.get("SECFORGE_DATABASE_PGBOUNCER", "").lower() in {"1", "true", "yes"}
    engine = create_async_engine(url, **engine_kwargs(url, pgbouncer))
    async with engine.connect() as connection:
        await connection.run_sync(_do_run)
    await engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(run_migrations_online())

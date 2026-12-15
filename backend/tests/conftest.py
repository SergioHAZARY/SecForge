"""Fixtures communes : base PostgreSQL de test (ou SQLite si indisponible), client HTTP, utilisateurs."""

from __future__ import annotations

import os
import secrets
from collections.abc import AsyncIterator

os.environ.setdefault("SECFORGE_ENV", "test")
os.environ.setdefault("SECFORGE_JWT_SECRET", secrets.token_urlsafe(48))
os.environ.setdefault("SECFORGE_DATABASE_URL", "sqlite+aiosqlite:///./.test.db")
os.environ.setdefault("SECFORGE_RUNNER", "fake")
os.environ.setdefault("SECFORGE_RATE_LIMIT_STORAGE", "memory://")

import httpx
import pytest
from sqlalchemy import text

from app.core.config import get_settings
from app.core.ratelimit import reset_limiter
from app.db.base import Base
from app.db.session import get_engine, get_sessionmaker

STRONG_PASSWORD = "Sup3r-Secr3t-Passw0rd!"


@pytest.fixture(scope="session", autouse=True)
async def _schema() -> AsyncIterator[None]:
    import app.models  # noqa: F401

    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield
    await engine.dispose()


@pytest.fixture(autouse=True)
async def _clean() -> AsyncIterator[None]:
    reset_limiter()
    yield
    engine = get_engine()
    async with engine.begin() as conn:
        for table in reversed(Base.metadata.sorted_tables):
            await conn.execute(text(f"DELETE FROM {table.name}"))  # noqa: S608 (noms de tables internes)


@pytest.fixture
async def session():
    async with get_sessionmaker()() as s:
        yield s


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    from app.main import create_app

    application = create_app()
    async with application.router.lifespan_context(application):
        transport = httpx.ASGITransport(app=application)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            yield c


async def register_and_login(client: httpx.AsyncClient, email: str, password: str = STRONG_PASSWORD) -> dict:
    r = await client.post("/api/v1/auth/register", json={"email": email, "password": password})
    assert r.status_code == 201, r.text
    r = await client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return r.json()


@pytest.fixture
async def admin_headers(client: httpx.AsyncClient) -> dict[str, str]:
    tokens = await register_and_login(client, "admin@secforge.io")  # 1er compte => admin
    return {"Authorization": f"Bearer {tokens['access_token']}"}


@pytest.fixture
async def user_headers(client: httpx.AsyncClient, admin_headers: dict[str, str]) -> dict[str, str]:
    tokens = await register_and_login(client, "alice@secforge.io")
    return {"Authorization": f"Bearer {tokens['access_token']}"}


@pytest.fixture
def settings():
    return get_settings()

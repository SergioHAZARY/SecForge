"""Point d'entrée FastAPI de SecForge."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from types import ModuleType

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import select

from app.api.routes import (
    auth,
    executor,
    findings,
    health,
    metrics,
    projects,
    remediations,
    reports,
    scans,
    soc,
    users,
    veille,
)
from app.core.config import get_settings
from app.core.errors import install_handlers
from app.core.logging import setup_logging
from app.core.security import hash_password
from app.db.session import get_sessionmaker
from app.models.user import Role, User
from app.soc.service import seed_builtin_rules

log = logging.getLogger("secforge")
MAX_BODY_BYTES = 25 * 1024 * 1024


async def bootstrap_admin() -> None:
    s = get_settings()
    if not (s.bootstrap_admin_email and s.bootstrap_admin_password):
        return
    async with get_sessionmaker()() as session:
        email = s.bootstrap_admin_email.lower()
        if await session.scalar(select(User.id).where(User.email == email)):
            return
        session.add(
            User(
                email=email,
                password_hash=hash_password(s.bootstrap_admin_password.get_secret_value()),
                full_name="Administrator",
                role=Role.admin,
                soc_level=3,
            )
        )
        await session.commit()
        log.info("bootstrap admin created", extra={"event": "bootstrap_admin"})


def run_migrations() -> None:
    """`alembic upgrade head` (dans un thread : env.py ouvre sa propre boucle asyncio)."""
    from alembic import command
    from alembic.config import Config

    root = Path(__file__).resolve().parents[1]
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    command.upgrade(cfg, "head")


async def _startup_hooks() -> None:
    if get_settings().migrate_on_startup:
        await asyncio.to_thread(run_migrations)
    await bootstrap_admin()
    async with get_sessionmaker()() as session:
        await seed_builtin_rules(session)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    await _startup_hooks()
    yield


def create_app() -> FastAPI:
    s = get_settings()
    setup_logging(s.log_level)
    app = FastAPI(
        title="SecForge API",
        version="1.0.0",
        lifespan=lifespan,
        docs_url=None if s.env == "prod" else "/docs",
        redoc_url=None,
        openapi_url=None if s.env == "prod" else "/openapi.json",
    )
    install_handlers(app)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=s.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "Accept-Language"],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > MAX_BODY_BYTES:
            return JSONResponse(status_code=413, content={"error": "payload_too_large"})
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if not request.url.path.startswith(("/docs", "/openapi.json")):
            response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        if s.env == "prod":
            response.headers.setdefault("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
        response.headers["Cache-Control"] = "no-store"
        return response

    app.include_router(health.router)
    for module in _api_modules():
        app.include_router(module.router, prefix=s.api_prefix)
    return app


def _api_modules() -> list[ModuleType]:
    return [auth, users, projects, scans, findings, reports, soc, veille, metrics, executor, remediations]


app = create_app() if get_settings().env != "test" else None  # en test, l'app est créée par les fixtures

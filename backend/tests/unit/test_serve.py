"""Point d'entrée PaaS (port $PORT) et migrations au démarrage."""

from __future__ import annotations

import sqlite3

import pytest

from app import serve
from app.main import run_migrations


def test_port_from_env(monkeypatch):
    monkeypatch.delenv("PORT", raising=False)
    assert serve.port_from_env() == 8000
    monkeypatch.setenv("PORT", "10000")
    assert serve.port_from_env() == 10000
    for bad in ("0", "70000", "abc"):
        monkeypatch.setenv("PORT", bad)
        with pytest.raises(ValueError):
            serve.port_from_env()


def test_main_runs_uvicorn(monkeypatch):
    seen = {}
    monkeypatch.setenv("PORT", "9000")
    monkeypatch.setattr(serve.uvicorn, "run", lambda app, **kw: seen.update(app=app, **kw))
    serve.main()
    assert seen["app"] == "app.main:app" and seen["port"] == 9000 and seen["proxy_headers"] is True


def test_run_migrations_creates_schema(tmp_path, monkeypatch):
    db = tmp_path / "m.db"
    monkeypatch.setenv("SECFORGE_DATABASE_URL", f"sqlite+aiosqlite:///{db}")
    run_migrations()
    tables = {r[0] for r in sqlite3.connect(db).execute("select name from sqlite_master where type='table'")}
    assert {"users", "scans", "findings", "incidents", "alembic_version"} <= tables
    run_migrations()  # idempotent


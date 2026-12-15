"""Mode exécuteur GitHub : soumission -> claim -> résultat distant -> scan complet, et garde-fous."""

from __future__ import annotations

import argparse
import uuid
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select

from app.core.github_oidc import ExecutorIdentity, OIDCError, get_verifier
from app.db.base import utcnow
from app.engine import remote, remote_exec
from app.engine.runner import RunResult
from app.models.scan import Scan, ScanStatus
from app.models.soc import Alert
from tests.unit.test_remote_executor import pipeline_result

GOOD = "good-oidc-token"


class StubVerifier:
    async def verify(self, token: str) -> ExecutorIdentity:
        if token != GOOD:
            raise OIDCError("bad token")
        return ExecutorIdentity("SergioHAZARY/SecForge", "wf", "7", "workflow_dispatch")


@pytest.fixture
async def gh_client(settings, monkeypatch):
    from app.main import create_app

    monkeypatch.setattr(settings, "executor", "github")
    monkeypatch.setattr("app.engine.url_validation.system_resolver", lambda h, p: ["140.82.121.4"])
    application = create_app()
    application.dependency_overrides[get_verifier] = lambda: StubVerifier()
    async with application.router.lifespan_context(application):
        transport = httpx.ASGITransport(app=application)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            yield c


EXEC = {"Authorization": f"Bearer {GOOD}"}


async def _login(client) -> dict[str, str]:
    from tests.conftest import register_and_login

    tokens = await register_and_login(client, "owner@secforge.io")
    return {"Authorization": f"Bearer {tokens['access_token']}"}


async def _submit(client, headers) -> str:
    r = await client.post(
        "/api/v1/scans", json={"repo_url": "https://github.com/demo/vulnerable-app.git", "ref": "main"}, headers=headers
    )
    assert r.status_code == 202, r.text
    assert r.json()["status"] == "queued"  # en mode github, l'API n'exécute rien elle-même
    return str(r.json()["id"])


async def test_remote_scan_lifecycle(gh_client, tmp_path, session):
    headers = await _login(gh_client)
    scan_id = await _submit(gh_client, headers)

    r = await gh_client.post("/api/v1/executor/claim", json={"scan_id": scan_id}, headers=EXEC)
    assert r.status_code == 200 and [c["scan_id"] for c in r.json()] == [scan_id]
    assert r.json()[0]["repo_url"].startswith("https://github.com/")
    # un second claim ne renvoie rien : le scan est déjà « running »
    assert (await gh_client.post("/api/v1/executor/claim", json={}, headers=EXEC)).json() == []

    result, sha = await pipeline_result(tmp_path)
    r = await gh_client.post(
        f"/api/v1/executor/scans/{scan_id}/result",
        content=remote.encode(result, sha),
        headers={**EXEC, "Content-Type": "application/gzip"},
    )
    assert r.status_code == 204, r.text

    detail = (await gh_client.get(f"/api/v1/scans/{scan_id}", headers=headers)).json()
    assert detail["status"] == "completed" and detail["commit_sha"] == sha
    assert detail["gate"] == "blocked"
    assert {t["tool"] for t in detail["tool_runs"]} >= {"semgrep", "gitleaks", "trivy-fs", "checkov", "syft"}
    assert (await gh_client.get(f"/api/v1/scans/{scan_id}/sbom", headers=headers)).status_code == 200
    slugs = {a.rule_slug for a in (await session.scalars(select(Alert))).all()}
    assert "scan-secret-exposed" in slugs

    # rejeu du même résultat refusé : le scan n'est plus en cours
    r = await gh_client.post(
        f"/api/v1/executor/scans/{scan_id}/result", content=remote.encode(result, sha), headers=EXEC
    )
    assert r.status_code == 409


async def test_executor_failure_and_guards(gh_client):
    headers = await _login(gh_client)
    scan_id = await _submit(gh_client, headers)

    assert (await gh_client.post("/api/v1/executor/claim", json={})).status_code == 401
    bad = {"Authorization": "Bearer forged"}
    assert (await gh_client.post("/api/v1/executor/claim", json={}, headers=bad)).status_code == 401
    # le jeton utilisateur SecForge ne donne pas accès à l'exécuteur
    assert (await gh_client.post("/api/v1/executor/claim", json={}, headers=headers)).status_code == 401

    assert (
        await gh_client.post(f"/api/v1/executor/scans/{scan_id}/fail", json={"error": "x"}, headers=EXEC)
    ).status_code == 409
    await gh_client.post("/api/v1/executor/claim", json={}, headers=EXEC)
    r = await gh_client.post(f"/api/v1/executor/scans/{scan_id}/result", content=b"garbage", headers=EXEC)
    assert r.status_code == 422
    r = await gh_client.post(
        f"/api/v1/executor/scans/{scan_id}/fail", json={"error": "RunnerError: boom"}, headers=EXEC
    )
    assert r.status_code == 204
    detail = (await gh_client.get(f"/api/v1/scans/{scan_id}", headers=headers)).json()
    assert detail["status"] == "failed" and detail["error"] == "RunnerError: boom"
    unknown = uuid.uuid4()
    assert (
        await gh_client.post(f"/api/v1/executor/scans/{unknown}/fail", json={"error": "x"}, headers=EXEC)
    ).status_code == 404


async def test_maintenance_fails_stale_scans(gh_client, session):
    headers = await _login(gh_client)
    scan_id = await _submit(gh_client, headers)
    await gh_client.post("/api/v1/executor/claim", json={}, headers=EXEC)
    scan = await session.get(Scan, uuid.UUID(scan_id))
    scan.started_at = utcnow() - timedelta(hours=3)
    await session.commit()
    r = await gh_client.post("/api/v1/executor/maintenance", headers=EXEC)
    assert r.status_code == 200 and r.json()["stale_scans_failed"] == 1
    await session.refresh(scan)
    assert scan.status == ScanStatus.failed and "timeout" in scan.error


async def test_executor_routes_hidden_in_queue_mode(client):
    assert (await client.post("/api/v1/executor/claim", json={}, headers=EXEC)).status_code == 404


# --- programme exécuteur (côté GitHub Actions), branché sur l'API de test via un client synchrone -----


class _SyncOverAsync:
    """Client httpx synchrone minimal qui relaie vers l'app ASGI de test (via la boucle courante)."""

    def __init__(self, async_client: httpx.AsyncClient, loop) -> None:
        self.c, self.loop = async_client, loop

    def post(self, url: str, **kw):
        import asyncio

        path = url.replace("http://test", "")
        return asyncio.run_coroutine_threadsafe(self.c.post(path, **kw), self.loop).result(timeout=60)

    def get(self, url: str, **kw):
        import asyncio

        path = url.replace("http://test", "")
        return asyncio.run_coroutine_threadsafe(self.c.get(path, **kw), self.loop).result(timeout=60)


async def test_remote_exec_program(gh_client, tmp_path, monkeypatch, settings):
    import asyncio

    from tests.unit.test_orchestrator import fixture_runner

    headers = await _login(gh_client)
    scan_id = await _submit(gh_client, headers)

    class _Runner:
        def run(self, spec):
            if not hasattr(self, "inner"):
                src = spec.args[-1].replace("/workspaces", settings.workspace_root)
                self.inner = fixture_runner(__import__("pathlib").Path(src))
            return self.inner.run(spec)

    client = remote_exec.ExecutorClient(
        "http://localhost",
        "aud",
        token_provider=lambda aud: GOOD,
        client=_SyncOverAsync(gh_client, asyncio.get_running_loop()),  # type: ignore[arg-type]
    )
    client.root = "http://test"
    client.base = "http://test/api/v1/executor"
    args = argparse.Namespace(maintenance=True, scan_id=scan_id, limit=2)
    old_root, old_mount, old_net = settings.workspace_root, settings.workspace_mount_type, settings.scanner_network
    try:
        assert await remote_exec.run(args, client, _Runner()) == 0
    finally:
        settings.workspace_root, settings.workspace_mount_type, settings.scanner_network = old_root, old_mount, old_net
    detail = (await gh_client.get(f"/api/v1/scans/{scan_id}", headers=headers)).json()
    assert detail["status"] == "completed", detail["error"]

    # aucun scan en attente
    assert await remote_exec.run(argparse.Namespace(maintenance=False, scan_id=None, limit=2), client) == 0

    # un clone en échec est signalé à l'API (sans URL dans le message)
    scan2 = await _submit(gh_client, headers)

    class _Failing:
        def run(self, spec):
            return RunResult(128, "", "fatal: repository not found", 5)

    try:
        assert (
            await remote_exec.run(argparse.Namespace(maintenance=False, scan_id=scan2, limit=1), client, _Failing())
            == 1
        )
    finally:
        settings.workspace_root, settings.workspace_mount_type, settings.scanner_network = old_root, old_mount, old_net
    detail = (await gh_client.get(f"/api/v1/scans/{scan2}", headers=headers)).json()
    assert detail["status"] == "failed" and detail["error"].startswith("RunnerError")


def test_oidc_token_requires_actions_env(monkeypatch):
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_URL", raising=False)
    with pytest.raises(RuntimeError):
        remote_exec.oidc_token("aud")


def test_client_requires_https():
    with pytest.raises(ValueError):
        remote_exec.ExecutorClient("http://evil.example", "aud")


def test_wait_ready_survives_sleeping_api():
    """Hébergeur en veille : 503 HTML puis erreur réseau, puis /healthz JSON => prêt."""
    answers = iter(
        [
            httpx.Response(503, headers={"content-type": "text/html"}, text="Waking up"),
            httpx.ConnectError("reset"),
            httpx.Response(200, headers={"content-type": "application/json"}, json={"status": "ok"}),
        ]
    )
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers["accept"])
        item = next(answers)
        if isinstance(item, Exception):
            raise item
        return item

    client = remote_exec.ExecutorClient(
        "https://api.example.test",
        "aud",
        token_provider=lambda a: GOOD,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    client.wait_ready(sleep=lambda s: None)
    assert len(seen) == 3 and seen[0].startswith("text/html")

    dead = remote_exec.ExecutorClient(
        "https://api.example.test",
        "aud",
        token_provider=lambda a: GOOD,
        client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(503))),
    )
    with pytest.raises(RuntimeError):
        dead.wait_ready(timeout=0, sleep=lambda s: None)

"""Exécuteur distant : transport du résultat, vérification OIDC GitHub, déclenchement du workflow."""

from __future__ import annotations

import gzip
import json
import secrets
import time
import uuid
from types import SimpleNamespace

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from pydantic import SecretStr

from app.core.config import get_settings
from app.core.github_oidc import GitHubOIDCVerifier, OIDCError
from app.db.session import engine_kwargs
from app.engine import remote
from app.engine.orchestrator import run_pipeline
from app.engine.url_validation import validate_repo_url
from app.engine.workspace import Workspace, clone_repository
from app.worker.queue import dispatch_github
from tests.unit.test_orchestrator import fixture_runner

REPO = "SergioHAZARY/SecForge"
WORKFLOW_REF = f"{REPO}/.github/workflows/scan-executor.yml@refs/heads/main"


async def pipeline_result(tmp_path):
    ws = Workspace(scan_id=uuid.uuid4(), root=tmp_path / "scan")
    ws.root.mkdir()
    runner = fixture_runner(ws.src)
    repo = validate_repo_url("https://github.com/demo/vulnerable-app", resolver=lambda h, p: ["140.82.121.4"])
    sha = clone_repository(runner, ws, repo, "main")
    return await run_pipeline(ws, runner), sha


# --- transport -------------------------------------------------------------------------------------------


async def test_roundtrip_preserves_findings_and_fingerprints(tmp_path):
    result, sha = await pipeline_result(tmp_path)
    decoded, commit = remote.decode(remote.encode(result, sha))
    assert commit == sha
    assert [f.fingerprint for f in decoded.findings] == [f.fingerprint for f in result.findings]
    assert decoded.sbom == result.sbom
    assert {r.tool for r in decoded.tool_runs} == {r.tool for r in result.tool_runs}
    assert decoded.tool_runs[0].started_at is not None
    assert set(decoded.raw_outputs) == set(result.raw_outputs)


async def test_fingerprint_is_recomputed_server_side(tmp_path):
    result, sha = await pipeline_result(tmp_path)
    data = remote.result_to_dict(result, sha)
    expected = data["findings"][0]["fingerprint"]
    data["findings"][0]["fingerprint"] = "forged"
    decoded, _ = remote.decode(gzip.compress(json.dumps(data).encode()))
    assert decoded.findings[0].fingerprint == expected


async def test_encode_drops_raw_outputs_then_sbom_to_fit(tmp_path):
    result, sha = await pipeline_result(tmp_path)
    full = remote.encode(result, sha)
    smaller = remote.encode(result, sha, limit=len(full) - 1)
    decoded, _ = remote.decode(smaller)
    assert len(smaller) < len(full)
    assert len(decoded.raw_outputs) < len(result.raw_outputs)
    assert len(decoded.findings) == len(result.findings)  # les findings ne sont jamais sacrifiés
    result.raw_outputs = {}
    no_raw = remote.encode(result, sha)
    decoded, _ = remote.decode(remote.encode(result, sha, limit=len(no_raw) - 1))
    assert decoded.sbom is None and len(decoded.findings) == len(result.findings)
    with pytest.raises(remote.PayloadError):
        remote.encode(result, sha, limit=10)


@pytest.mark.parametrize(
    "payload",
    [
        b"not gzip",
        gzip.compress(b"[]"),
        gzip.compress(json.dumps({"version": 99}).encode()),
        gzip.compress(json.dumps({"version": 1, "findings": [{"tool": "x"}]}).encode()),
        gzip.compress(
            json.dumps(
                {
                    "version": 1,
                    "findings": [],
                    "tool_runs": [{"tool": "x", "category": "sast", "image": "i", "status": "pwned"}],
                }
            ).encode()
        ),
        gzip.compress(json.dumps({"version": 1, "findings": [], "sbom": "x"}).encode()),
        gzip.compress(json.dumps({"version": 1, "findings": [], "commit_sha": "a" * 200}).encode()),
    ],
)
def test_decode_rejects_invalid_payloads(payload):
    with pytest.raises(remote.PayloadError):
        remote.decode(payload)


def test_decode_rejects_gzip_bomb(monkeypatch):
    monkeypatch.setattr(remote, "MAX_DECOMPRESSED_BYTES", 1000)
    bomb = gzip.compress(json.dumps({"version": 1, "findings": [], "pad": "A" * 100_000}).encode())
    with pytest.raises(remote.PayloadError):
        remote.decode(bomb)


# --- OIDC ------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_token(key, **overrides):
    now = int(time.time())
    claims = {
        "iss": "https://token.actions.githubusercontent.com",
        "aud": "secforge-executor",
        "iat": now,
        "exp": now + 300,
        "repository": REPO,
        "job_workflow_ref": WORKFLOW_REF,
        "ref": "refs/heads/main",
        "event_name": "workflow_dispatch",
        "run_id": "42",
    }
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "k1"})


@pytest.fixture
def verifier(rsa_key):
    resolver = SimpleNamespace(get_signing_key_from_jwt=lambda token: SimpleNamespace(key=rsa_key.public_key()))
    return GitHubOIDCVerifier(get_settings(), resolver=resolver)


async def test_oidc_accepts_expected_workflow(verifier, rsa_key):
    identity = await verifier.verify(make_token(rsa_key))
    assert identity.run_id == "42" and identity.event == "workflow_dispatch"
    # la casse du propriétaire GitHub n'est pas significative
    assert verifier.verify_sync(make_token(rsa_key, repository=REPO.lower(), job_workflow_ref=WORKFLOW_REF.lower()))


@pytest.mark.parametrize(
    "overrides",
    [
        {"repository": "attacker/SecForge"},
        {"job_workflow_ref": f"{REPO}/.github/workflows/other.yml@refs/heads/main"},
        {"job_workflow_ref": f"{REPO}/.github/workflows/scan-executor.yml@refs/heads/evil"},
        {"ref": "refs/pull/1/merge"},
        {"event_name": "pull_request_target"},
        {"aud": "another-api"},
        {"iss": "https://evil.example"},
        {"exp": int(time.time()) - 3600},
        {"repository": None},
    ],
)
def test_oidc_rejects_foreign_or_invalid_tokens(verifier, rsa_key, overrides):
    with pytest.raises(OIDCError):
        verifier.verify_sync(make_token(rsa_key, **overrides))


def test_oidc_rejects_token_signed_by_another_key(verifier):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(OIDCError):
        verifier.verify_sync(make_token(other))


def test_oidc_rejects_hs256_confusion(verifier):
    token = jwt.encode({"iss": "x"}, secrets.token_urlsafe(32), algorithm="HS256")
    with pytest.raises(OIDCError):
        verifier.verify_sync(token)


# --- déclenchement du workflow & moteur DB ----------------------------------------------------------------


async def test_dispatch_github(settings, monkeypatch):
    assert await dispatch_github(uuid.uuid4(), settings) is False  # pas de jeton : le cron prendra le relais
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers["Authorization"]
        seen["body"] = json.loads(request.content)
        return httpx.Response(204)

    monkeypatch.setattr(settings, "github_dispatch_token", SecretStr("github_pat_test"))
    scan_id = uuid.uuid4()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assert await dispatch_github(scan_id, settings, client) is True
    assert seen["url"].endswith("/repos/SergioHAZARY/SecForge/actions/workflows/scan-executor.yml/dispatches")
    assert seen["auth"] == "Bearer github_pat_test"
    assert seen["body"] == {"ref": "main", "inputs": {"scan_id": str(scan_id)}}

    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(403))) as client:
        assert await dispatch_github(scan_id, settings, client) is False

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    async with httpx.AsyncClient(transport=httpx.MockTransport(boom)) as client:
        assert await dispatch_github(scan_id, settings, client) is False


def test_engine_kwargs_for_poolers():
    assert engine_kwargs("sqlite+aiosqlite:///x.db", True) == {}
    assert engine_kwargs("postgresql+asyncpg://h/db", False) == {"pool_pre_ping": True}
    pooled = engine_kwargs("postgresql+asyncpg://h/db", True)
    assert pooled["connect_args"]["statement_cache_size"] == 0
    names = {pooled["connect_args"]["prepared_statement_name_func"]() for _ in range(3)}
    assert len(names) == 3


def test_executor_repository_validated():
    from app.core.config import Settings

    with pytest.raises(ValueError):
        Settings(jwt_secret="x" * 40, executor_repository="not a repo")  # type: ignore[arg-type]


def test_database_url_driver_normalized():
    from app.core.config import Settings

    for raw in ("postgresql://u:p@h:5432/db", "postgres://u:p@h:5432/db"):
        s = Settings(jwt_secret="x" * 40, database_url=raw)  # type: ignore[arg-type]
        assert s.database_url == "postgresql+asyncpg://u:p@h:5432/db"
    kept = Settings(jwt_secret="x" * 40, database_url="sqlite+aiosqlite:///x.db")  # type: ignore[arg-type]
    assert kept.database_url == "sqlite+aiosqlite:///x.db"


def test_trivy_cache_is_a_writable_host_dir_in_executor(tmp_path):
    import stat

    from app.core.config import get_settings
    from app.engine.adapters.trivy import cache_mount
    from app.engine.remote_exec import _prepare_settings

    get_settings.cache_clear()
    try:
        assert cache_mount(get_settings()).kind == "volume"  # compose / K8s : volume nommé
        root = tmp_path / "secforge-exec-x"
        root.mkdir()
        _prepare_settings(root)
        mount = cache_mount(get_settings())
        cache = tmp_path / "secforge-trivy-cache"
        assert mount.kind == "bind" and mount.source == str(cache) and not mount.read_only
        assert stat.S_IMODE(cache.stat().st_mode) == 0o777  # scanners en UID 65532
    finally:
        get_settings.cache_clear()

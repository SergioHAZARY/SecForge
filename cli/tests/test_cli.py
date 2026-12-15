"""Tests de la CLI contre une API simulée (httpx.MockTransport) — aucun réseau."""

from __future__ import annotations

import json
import stat

import httpx
import pytest
from typer.testing import CliRunner

from secforge_cli import main
from secforge_cli.client import ApiError, Credentials, normalize_url

runner = CliRunner()


class FakeApi:
    def __init__(self, counts: dict[str, int], gate: str = "passed", final: str = "completed"):
        self.counts, self.gate, self.final = counts, gate, final
        self.polls = 0
        self.refreshed = 0
        self.access = "acc-1"

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/api/v1")
        auth = request.headers.get("authorization", "")
        if path == "/auth/login":
            body = json.loads(request.content)
            if body["password"] != "Good-Passw0rd!":
                return httpx.Response(401, json={"detail": "Identifiants invalides."})
            return httpx.Response(200, json={"access_token": self.access, "refresh_token": "ref-1"})
        if path == "/auth/refresh":
            self.refreshed += 1
            self.access = "acc-2"
            return httpx.Response(200, json={"access_token": "acc-2", "refresh_token": "ref-2"})
        if auth != f"Bearer {self.access}":
            return httpx.Response(401, json={"detail": "Jeton invalide ou expiré."})
        if path == "/auth/me":
            return httpx.Response(200, json={"email": "ci@example.org", "role": "user", "soc_level": 0})
        if path == "/scans" and request.method == "POST":
            body = json.loads(request.content)
            if body["repo_url"].startswith("file://"):
                return httpx.Response(422, json={"detail": "URL de dépôt refusée : scheme."})
            return httpx.Response(202, json={"id": "scan-1", "status": "queued"})
        if path == "/scans/scan-1":
            self.polls += 1
            status = "running" if self.polls < 2 else self.final
            return httpx.Response(
                200,
                json={
                    "id": "scan-1",
                    "repo_url": "https://github.com/a/b",
                    "status": status,
                    "gate": self.gate,
                    "risk_score": 42,
                    "risk_grade": "C",
                    "severity_counts": self.counts,
                    "error": "boom",
                    "trend": {"new": 3, "resolved": 1, "persistent": 2},
                },
            )
        if path == "/scans/scan-1/report":
            fmt = request.url.params["format"]
            return httpx.Response(200, content=json.dumps({"version": "2.1.0", "fmt": fmt}).encode())
        if path == "/soc/ingest":
            return httpx.Response(200, json={"stored": 3, "alerts_created": 1, "rejected_lines": 0})
        return httpx.Response(404, json={"detail": "not found"})


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    for var in ("SECFORGE_URL", "SECFORGE_EMAIL", "SECFORGE_PASSWORD"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr("time.sleep", lambda _s: None)
    yield
    main._transport = None


def use(api: FakeApi) -> FakeApi:
    main._transport = httpx.MockTransport(api)
    return api


def login() -> None:
    r = runner.invoke(
        main.app,
        ["login", "--url", "http://localhost:8080", "--email", "ci@example.org", "--password", "Good-Passw0rd!"],
    )
    assert r.exit_code == 0, r.output


def test_login_stores_tokens_with_0600():
    use(FakeApi({}))
    login()
    p = Credentials.path()
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert json.loads(p.read_text())["refresh_token"] == "ref-1"


def test_login_failure_exit_3():
    use(FakeApi({}))
    r = runner.invoke(main.app, ["login", "--url", "http://localhost:8080", "--email", "x@y.z", "--password", "bad"])
    assert r.exit_code == 3


def test_scan_passes_below_threshold():
    use(FakeApi({"CRITICAL": 0, "HIGH": 2}))
    login()
    r = runner.invoke(main.app, ["scan", "https://github.com/a/b"])
    assert r.exit_code == 0, r.output


def test_scan_fails_on_threshold():
    use(FakeApi({"CRITICAL": 0, "HIGH": 2}))
    login()
    r = runner.invoke(main.app, ["scan", "https://github.com/a/b", "--fail-on", "HIGH"])
    assert r.exit_code == 1


def test_scan_fails_on_blocked_gate_unless_disabled():
    use(FakeApi({}, gate="blocked"))
    login()
    assert runner.invoke(main.app, ["scan", "https://github.com/a/b"]).exit_code == 1
    use(FakeApi({}, gate="blocked"))
    assert runner.invoke(main.app, ["scan", "https://github.com/a/b", "--no-fail-on-gate"]).exit_code == 0


def test_scan_writes_sarif(tmp_path):
    use(FakeApi({}))
    login()
    out = tmp_path / "r.sarif"
    r = runner.invoke(main.app, ["scan", "https://github.com/a/b", "-f", "sarif", "-o", str(out)])
    assert r.exit_code == 0 and json.loads(out.read_text())["fmt"] == "sarif"


def test_failed_scan_and_validation_errors_exit_2():
    use(FakeApi({}, final="failed"))
    login()
    assert runner.invoke(main.app, ["scan", "https://github.com/a/b"]).exit_code == 2
    r = runner.invoke(main.app, ["scan", "file:///etc/passwd"])
    assert r.exit_code == 2 and "refusée" in r.output


def test_no_wait_prints_id():
    use(FakeApi({}))
    login()
    r = runner.invoke(main.app, ["scan", "https://github.com/a/b", "--no-wait"])
    assert r.exit_code == 0 and r.stdout.strip().endswith("scan-1")


def test_token_refresh_on_401():
    api = use(FakeApi({}))
    login()
    api.access = "rotated-elsewhere"  # l'access token local devient invalide
    api_refresh = api.refreshed
    r = runner.invoke(main.app, ["whoami"])
    assert r.exit_code == 0 and api.refreshed == api_refresh + 1
    assert json.loads(Credentials.path().read_text())["refresh_token"] == "ref-2"


def test_env_credentials_for_ci(monkeypatch):
    use(FakeApi({}))
    monkeypatch.setenv("SECFORGE_URL", "http://localhost:8080")
    monkeypatch.setenv("SECFORGE_EMAIL", "ci@example.org")
    monkeypatch.setenv("SECFORGE_PASSWORD", "Good-Passw0rd!")
    r = runner.invoke(main.app, ["whoami"])
    assert r.exit_code == 0 and "ci@example.org" in r.stdout
    assert not Credentials.path().exists()  # rien n'est écrit sur disque en CI


def test_unauthenticated_exit_3():
    use(FakeApi({}))
    assert runner.invoke(main.app, ["status", "scan-1"]).exit_code == 3


def test_soc_ingest(tmp_path):
    use(FakeApi({}))
    login()
    log = tmp_path / "auth.log"
    log.write_text("Jun 10 14:30:01 h sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2\n")
    r = runner.invoke(main.app, ["soc", "ingest", str(log), "--format", "auth"])
    assert r.exit_code == 0 and json.loads(r.stdout)["alerts_created"] == 1


def test_https_required_for_remote_hosts():
    assert normalize_url("http://localhost:8080/") == "http://localhost:8080"
    assert normalize_url("https://secforge.example.org/") == "https://secforge.example.org"
    with pytest.raises(ApiError):
        normalize_url("http://secforge.example.org")
    with pytest.raises(ApiError):
        normalize_url("ftp://x")


def test_exceeds():
    assert main.exceeds({"CRITICAL": 1}, "CRITICAL")
    assert not main.exceeds({"HIGH": 5}, "CRITICAL")
    assert main.exceeds({"MEDIUM": 1}, "medium")

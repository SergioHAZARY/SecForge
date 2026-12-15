"""Intégration API : soumission -> exécution (FakeRunner + fixtures) -> agrégation -> triage -> rapports."""

from __future__ import annotations

import json

import pytest
from sqlalchemy import select

from app.models.soc import Alert
from tests.unit.test_orchestrator import fixture_runner


@pytest.fixture
def scan_env(monkeypatch, settings, tmp_path):
    monkeypatch.setattr(settings, "inline_jobs", True)
    monkeypatch.setattr(settings, "workspace_root", str(tmp_path / "ws"))
    (tmp_path / "ws").mkdir()
    monkeypatch.setattr("app.engine.url_validation.system_resolver", lambda h, p: ["140.82.121.4"])
    runners = []

    def factory():
        # chaque scan reçoit un runner qui « clone » le dépôt de démo dans son workspace
        class _Lazy:
            def run(self, spec):
                if not hasattr(self, "inner"):
                    scan_dir = spec.args[-1].split("/")[2]
                    self.inner = fixture_runner(tmp_path / "ws" / scan_dir / "src")
                return self.inner.run(spec)

        r = _Lazy()
        runners.append(r)
        return r

    monkeypatch.setattr("app.engine.service.build_runner", factory)
    return runners


async def _submit(client, headers, url="https://github.com/demo/vulnerable-app.git"):
    r = await client.post("/api/v1/scans", json={"repo_url": url, "ref": "main"}, headers=headers)
    assert r.status_code == 202, r.text
    return r.json()


async def test_scan_end_to_end(client, user_headers, scan_env, session):
    scan = await _submit(client, user_headers)
    detail = (await client.get(f"/api/v1/scans/{scan['id']}", headers=user_headers)).json()
    assert detail["status"] == "completed", detail["error"]
    assert detail["commit_sha"] == "a" * 40
    assert detail["gate"] == "blocked"  # secrets détectés
    assert detail["risk_score"] > 50 and detail["risk_grade"] in ("D", "E", "F")
    assert sum(1 for v in detail["category_counts"].values() if v) >= 4  # >= 4 catégories de scanners
    assert detail["owasp_counts"]["A03:2021-Injection"] >= 1
    assert {t["tool"] for t in detail["tool_runs"]} >= {"semgrep", "gitleaks", "trivy-fs", "checkov", "syft"}
    assert detail["trend"]["badge"] == "worse" and detail["trend"]["sbom"]["components"] > 0

    page = (
        await client.get(
            f"/api/v1/scans/{scan['id']}/findings?severity=CRITICAL&sort=title&order=asc", headers=user_headers
        )
    ).json()
    assert page["total"] > 0 and all(f["severity"] == "CRITICAL" for f in page["items"])
    assert set(page["facets"]["category"]) == {"sast", "secret", "dependency", "iac", "image"}
    search = (await client.get(f"/api/v1/scans/{scan['id']}/findings?q=pyyaml", headers=user_headers)).json()
    assert search["total"] >= 1

    sbom = await client.get(f"/api/v1/scans/{scan['id']}/sbom", headers=user_headers)
    assert sbom.status_code == 200 and sbom.json()["bomFormat"] == "CycloneDX"
    # Le SOC a reçu des alertes issues du scan (secret exposé + vulnérabilité critique)
    slugs = {a.rule_slug for a in (await session.scalars(select(Alert))).all()}
    assert {"scan-secret-exposed", "scan-critical-vulnerability"} <= slugs


async def test_triage_persists_across_scans_and_trend(client, user_headers, scan_env):
    s1 = await _submit(client, user_headers)
    sqli = (await client.get(f"/api/v1/scans/{s1['id']}/findings?q=formatted-sql", headers=user_headers)).json()[
        "items"
    ][0]
    r = await client.patch(
        f"/api/v1/findings/{sqli['id']}",
        headers=user_headers,
        json={"status": "false_positive", "justification": "short"},
    )
    assert r.status_code == 422  # justification obligatoire
    r = await client.patch(
        f"/api/v1/findings/{sqli['id']}",
        headers=user_headers,
        json={"status": "false_positive", "justification": "Requête sur table de démo isolée"},
    )
    assert r.status_code == 200 and r.json()["status"] == "false_positive"
    secret = (await client.get(f"/api/v1/scans/{s1['id']}/findings?category=secret", headers=user_headers)).json()[
        "items"
    ][0]
    r = await client.patch(
        f"/api/v1/findings/{secret['id']}",
        headers=user_headers,
        json={"status": "accepted", "justification": "Clé factice de démonstration"},
    )
    assert r.status_code == 200

    s2 = (await client.post(f"/api/v1/scans/{s1['id']}/rescan", headers=user_headers)).json()
    d2 = (await client.get(f"/api/v1/scans/{s2['id']}", headers=user_headers)).json()
    assert d2["status"] == "completed" and d2["previous_scan_id"] == s1["id"]
    assert d2["trend"]["new"] == 0 and d2["trend"]["resolved"] == 0 and d2["trend"]["badge"] == "stable"
    same = (await client.get(f"/api/v1/scans/{s2['id']}/findings?q=formatted-sql", headers=user_headers)).json()[
        "items"
    ][0]
    assert same["status"] == "false_positive"  # décision héritée
    assert same["first_seen"] == sqli["first_seen"]  # first_seen conservé
    detail = (await client.get(f"/api/v1/findings/{same['id']}", headers=user_headers)).json()
    assert detail["audit"][0]["to_status"] == "false_positive" and detail["raw"]["check_id"]

    project = (await client.get(f"/api/v1/projects/{s1['project_id']}", headers=user_headers)).json()
    assert project["scans_count"] == 2 and len(project["history"]) == 2


async def test_reports(client, user_headers, scan_env):
    scan = await _submit(client, user_headers)
    sid = scan["id"]
    rj = await client.get(f"/api/v1/scans/{sid}/report?format=json", headers=user_headers)
    assert rj.status_code == 200 and rj.json()["schema"] == "secforge-report/1.0"
    sarif = (await client.get(f"/api/v1/scans/{sid}/report?format=sarif", headers=user_headers)).json()
    assert sarif["version"] == "2.1.0" and sarif["runs"]
    res = sarif["runs"][0]["results"][0]
    assert res["partialFingerprints"]["secforge/v1"] and res["level"] in ("error", "warning", "note", "none")
    html = await client.get(
        f"/api/v1/scans/{sid}/report?format=html", headers={**user_headers, "Accept-Language": "en"}
    )
    assert "SecForge security report" in html.text and "<script" not in html.text
    pdf = await client.get(f"/api/v1/scans/{sid}/report?format=pdf", headers=user_headers)
    assert pdf.content.startswith(b"%PDF") and pdf.headers["content-type"] == "application/pdf"


async def test_ssrf_and_injection_rejected_by_api(client, user_headers, scan_env):
    for url in (
        "file:///etc/passwd",
        "https://127.0.0.1/a/b",
        "https://user:pw@github.com/a/b",
        "ext::sh -c id",
        "http://169.254.169.254/latest",
    ):
        r = await client.post("/api/v1/scans", json={"repo_url": url}, headers=user_headers)
        assert r.status_code == 422, url
        assert r.json()["error"] == "invalid_repo_url"
    r = await client.post(
        "/api/v1/scans", json={"repo_url": "https://github.com/a/b", "ref": "--upload-pack=x"}, headers=user_headers
    )
    assert r.status_code == 422


async def test_idor_protection(client, admin_headers, user_headers, scan_env):
    scan = await _submit(client, user_headers)
    from tests.conftest import register_and_login

    other = await register_and_login(client, "mallory@secforge.io")
    h = {"Authorization": f"Bearer {other['access_token']}"}
    for path in (
        f"/api/v1/scans/{scan['id']}",
        f"/api/v1/scans/{scan['id']}/findings",
        f"/api/v1/projects/{scan['project_id']}",
        f"/api/v1/scans/{scan['id']}/report?format=json",
    ):
        assert (await client.get(path, headers=h)).status_code == 404, path
    assert (await client.get(f"/api/v1/scans/{scan['id']}", headers=admin_headers)).status_code == 200
    assert (await client.get("/api/v1/projects", headers=h)).json() == []


async def test_dashboard_and_metrics(client, admin_headers, scan_env, settings, monkeypatch):
    await _submit(client, admin_headers)
    d = (await client.get("/api/v1/dashboard", headers=admin_headers)).json()
    assert d["projects"] == 1 and d["open_by_severity"]["CRITICAL"] > 0 and "soc" in d
    assert d["gates"] == {"blocked": 1}
    m = await client.get("/api/v1/metrics", headers=admin_headers)
    assert m.status_code == 200 and "secforge_scans_total" in m.text and "secforge_findings_open" in m.text
    from pydantic import SecretStr

    monkeypatch.setattr(settings, "metrics_token", SecretStr("prom-token-0123456789"))
    assert (
        await client.get("/api/v1/metrics", headers={"Authorization": "Bearer prom-token-0123456789"})
    ).status_code == 200
    assert (await client.get("/api/v1/metrics", headers={"Authorization": "Bearer wrong"})).status_code == 401


async def test_failed_clone_marks_scan_failed(client, user_headers, scan_env, monkeypatch):
    from app.engine.runner import FakeRunner, RunResult

    monkeypatch.setattr(
        "app.engine.service.build_runner",
        lambda: FakeRunner({"git-clone": RunResult(128, "", "fatal: repository not found", 5)}),
    )
    scan = await _submit(client, user_headers)
    d = (await client.get(f"/api/v1/scans/{scan['id']}", headers=user_headers)).json()
    assert d["status"] == "failed" and "repository not found" in d["error"]
    r = await client.get(f"/api/v1/scans/{scan['id']}/report", headers=user_headers)
    assert r.status_code == 409


async def test_veille_with_kev(client, admin_headers, scan_env):
    await _submit(client, admin_headers)
    kev = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2021-44906",
                "vendorProject": "minimist",
                "product": "minimist",
                "vulnerabilityName": "Prototype pollution",
                "dateAdded": "2024-01-02",
                "dueDate": "2024-01-23",
                "knownRansomwareCampaignUse": "Unknown",
            },
            {"cveID": "not-a-cve"},
        ]
    }
    r = await client.post("/api/v1/veille/kev", headers=admin_headers, content=json.dumps(kev))
    assert r.status_code == 200 and r.json() == {"imported": 1}
    v = (await client.get("/api/v1/veille/vulnerabilities", headers=admin_headers)).json()
    assert v["kev_matches"] == 1 and v["items"][0]["id"] == "CVE-2021-44906"

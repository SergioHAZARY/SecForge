"""API de correction automatique : demande, garde-fous, réclamation et rapport par l'exécuteur."""

from __future__ import annotations

import uuid

from app.engine import remote
from tests.conftest import register_and_login
from tests.integration.test_executor_api import EXEC, _submit, gh_client  # noqa: F401 (fixture)
from tests.unit.test_remote_executor import pipeline_result


async def _completed_scan(client, tmp_path) -> tuple[dict[str, str], str]:
    tokens = await register_and_login(client, "owner@secforge.io")
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    scan_id = await _submit(client, headers)
    await client.post("/api/v1/executor/claim", json={"scan_id": scan_id}, headers=EXEC)
    result, sha = await pipeline_result(tmp_path)
    r = await client.post(f"/api/v1/executor/scans/{scan_id}/result", content=remote.encode(result, sha), headers=EXEC)
    assert r.status_code == 204
    return headers, scan_id


async def test_remediation_lifecycle(gh_client, tmp_path, monkeypatch):  # noqa: F811
    dispatched = []

    async def fake_dispatch(inputs, settings, client=None):
        dispatched.append(inputs)
        return True

    monkeypatch.setattr("app.api.routes.remediations.dispatch_workflow", fake_dispatch)
    headers, scan_id = await _completed_scan(gh_client, tmp_path)

    page = (await gh_client.get(f"/api/v1/scans/{scan_id}/findings?page_size=200", headers=headers)).json()
    fixable = [f for f in page["items"] if f["fix_kind"]]
    assert {f["fix_kind"] for f in fixable} >= {"npm_audit_fix", "pip_pin"}

    r = await gh_client.post(f"/api/v1/scans/{scan_id}/remediations", json={}, headers=headers)
    assert r.status_code == 202, r.text
    rem = r.json()
    assert rem["status"] == "queued" and len(rem["items"]) == len(fixable)
    assert dispatched == [{"remediation_id": rem["id"]}]
    # une seule correction à la fois par analyse
    assert (await gh_client.post(f"/api/v1/scans/{scan_id}/remediations", json={}, headers=headers)).status_code == 409

    claim = (
        await gh_client.post("/api/v1/executor/remediations/claim", json={"remediation_id": rem["id"]}, headers=EXEC)
    ).json()
    assert claim["repo_url"].startswith("https://github.com/") and len(claim["items"]) == len(fixable)
    again = await gh_client.post(
        "/api/v1/executor/remediations/claim", json={"remediation_id": rem["id"]}, headers=EXEC
    )
    assert again.status_code == 200 and again.json() is None

    bad = {"status": "completed", "pr_url": "https://evil.example/pull/1", "branch": f"secforge/fix-{rem['id'][:8]}"}
    assert (
        await gh_client.post(f"/api/v1/executor/remediations/{rem['id']}/result", json=bad, headers=EXEC)
    ).status_code == 422
    report = {
        "status": "completed",
        "branch": f"secforge/fix-{rem['id'][:8]}",
        "pr_url": "https://github.com/demo/vulnerable-app/pull/12",
        "summary": {
            "applied": [{"finding_id": fixable[0]["id"], "kind": fixable[0]["fix_kind"], "detail": "ok"}],
            "skipped": [],
        },
    }
    r = await gh_client.post(f"/api/v1/executor/remediations/{rem['id']}/result", json=report, headers=EXEC)
    assert r.status_code == 204
    assert (
        await gh_client.post(f"/api/v1/executor/remediations/{rem['id']}/result", json=report, headers=EXEC)
    ).status_code == 409

    listed = (await gh_client.get(f"/api/v1/scans/{scan_id}/remediations", headers=headers)).json()
    assert listed[0]["status"] == "completed" and listed[0]["pr_url"].endswith("/pull/12")
    assert listed[0]["summary"]["applied"][0]["detail"] == "ok"

    # nouvelle demande possible une fois la précédente terminée ; sélection sans finding corrigeable => 422
    r = await gh_client.post(
        f"/api/v1/scans/{scan_id}/remediations", json={"finding_ids": [str(uuid.uuid4())]}, headers=headers
    )
    assert r.status_code == 422


async def test_remediation_guards(gh_client, client, tmp_path, monkeypatch):  # noqa: F811
    async def fake_dispatch(inputs, settings, client=None):
        return False

    monkeypatch.setattr("app.api.routes.remediations.dispatch_workflow", fake_dispatch)
    _headers, scan_id = await _completed_scan(gh_client, tmp_path)
    other = await register_and_login(gh_client, "mallory@secforge.io")
    r = await gh_client.post(
        f"/api/v1/scans/{scan_id}/remediations", json={}, headers={"Authorization": f"Bearer {other['access_token']}"}
    )
    assert r.status_code == 404  # anti-IDOR
    assert (await gh_client.post(f"/api/v1/scans/{scan_id}/remediations", json={})).status_code == 401
    unknown = await gh_client.post(
        f"/api/v1/executor/remediations/{uuid.uuid4()}/result", json={"status": "failed"}, headers=EXEC
    )
    assert unknown.status_code == 404
    assert (
        await gh_client.post("/api/v1/executor/remediations/claim", json={"remediation_id": str(uuid.uuid4())})
    ).status_code == 401

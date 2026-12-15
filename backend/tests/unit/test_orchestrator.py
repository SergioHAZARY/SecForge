"""Pipeline complet (clone simulé + 10 jobs scanners) avec FakeRunner et sorties figées."""

from __future__ import annotations

import shutil
import uuid
from pathlib import Path

from app.engine.orchestrator import run_pipeline
from app.engine.runner import ContainerSpec, FakeRunner, RunResult
from app.engine.url_validation import validate_repo_url
from app.engine.workspace import Workspace, clone_repository, destroy_workspace
from app.models.finding import Category

FIX = Path(__file__).parent.parent / "fixtures" / "scanners"
DEMO = Path(__file__).resolve().parents[3] / "demo" / "vulnerable-app"


def fixture_runner(src: Path, fail: set[str] | None = None) -> FakeRunner:
    fail = fail or set()

    def out(name: str, code: int = 0):
        return RunResult(code, (FIX / name).read_text(), "", 5)

    def clone(spec: ContainerSpec) -> RunResult:
        shutil.copytree(DEMO, src)
        return RunResult(0, "", "", 10)

    outputs = {
        "git-clone": clone,
        "git-rev-parse": RunResult(0, "a" * 40 + "\n", "", 1),
        "semgrep": out("semgrep.json", 1),
        "gitleaks": out("gitleaks.json"),
        "trivy-fs": out("trivy_fs.json"),
        "trivy-config": out("trivy_config.json"),
        "trivy-image": out("trivy_image.json"),
        "checkov": out("checkov.json"),
        "pip-audit": out("pip_audit.json", 1),
        "npm-audit": out("npm_audit.json", 1),
        "syft": out("syft_cyclonedx.json"),
    }
    for name in fail:
        outputs[name] = RunResult(2, "", "boom", 3)
    return FakeRunner(outputs)


async def test_full_pipeline(tmp_path):
    ws = Workspace(scan_id=uuid.uuid4(), root=tmp_path / "scan")
    ws.root.mkdir()
    runner = fixture_runner(ws.src)
    repo = validate_repo_url("https://github.com/demo/vulnerable-app", resolver=lambda h, p: ["140.82.121.4"])
    sha = clone_repository(runner, ws, repo, "main")
    assert sha == "a" * 40
    progress = []

    async def cb(report):
        progress.append((report.tool, report.status))

    result = await run_pipeline(ws, runner, cb)
    tools = {r.tool for r in result.tool_runs}
    assert {
        "semgrep",
        "gitleaks",
        "trivy-fs",
        "syft",
        "checkov",
        "trivy-config",
        "pip-audit:requirements.txt",
        "npm-audit:.",
        "trivy-image:python:3.7",
    } <= tools
    assert all(r.status == "success" for r in result.tool_runs), [(r.tool, r.error) for r in result.tool_runs]
    cats = {f.category for f in result.findings}
    assert cats == {Category.sast, Category.secret, Category.dependency, Category.iac, Category.image}
    assert result.sbom and result.sbom["bomFormat"] == "CycloneDX"
    assert len({f.fingerprint for f in result.findings}) == len(result.findings)  # dédupliqué
    npm = [f for f in result.findings if f.tool == "npm-audit"]
    assert npm and all(f.installed_version for f in npm)  # version lue dans package-lock.json
    assert any(len(f.tools) > 1 for f in result.findings)  # fusion inter-outils
    image = [f for f in result.findings if f.category == Category.image]
    assert all(f.file_path == "image:python:3.7" for f in image)
    assert ("semgrep", "running") in progress and ("semgrep", "success") in progress
    # Tous les scanners montent le workspace en lecture seule et ne tournent pas en root
    for spec in runner.calls:
        if spec.tool not in ("git-clone", "git-checkout"):
            assert all(m.read_only for m in spec.mounts if m.target == "/workspaces")
    destroy_workspace(ws)
    assert not ws.root.exists()


async def test_pipeline_survives_failing_scanner(tmp_path):
    ws = Workspace(scan_id=uuid.uuid4(), root=tmp_path / "scan")
    ws.root.mkdir()
    shutil.copytree(DEMO, ws.src)
    runner = fixture_runner(ws.src, fail={"semgrep", "checkov"})
    result = await run_pipeline(ws, runner)
    failed = {r.tool: r for r in result.tool_runs if r.status == "failed"}
    assert set(failed) == {"semgrep", "checkov"} and "boom" in (failed["semgrep"].error or "")
    assert not any(f.tool == "semgrep" for f in result.findings)
    assert any(f.tool == "gitleaks" for f in result.findings)

"""Orchestration d'un scan : clone -> détection -> scanners en parallèle -> parsing -> normalisation -> dédup.

Cette couche ne touche pas à la base de données : elle reçoit un callback de progression et renvoie
un `PipelineResult`, ce qui la rend testable avec un FakeRunner et des sorties figées.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.core.config import Settings, get_settings
from app.engine.adapters import ADAPTERS, ParseError, ScannerAdapter, SyftSbom, Target
from app.engine.detect import Detection, detect
from app.engine.normalize import NormalizedFinding, deduplicate, read_context
from app.engine.runner import ContainerRunner, RunResult
from app.engine.workspace import Workspace

log = logging.getLogger("secforge.engine")

ProgressCb = Callable[["ToolRunReport"], Awaitable[None]]


@dataclass
class ToolRunReport:
    tool: str
    category: str
    image: str
    status: str  # running | success | failed | skipped
    started_at: datetime | None = None
    finished_at: datetime | None = None
    duration_ms: int | None = None
    findings_count: int = 0
    error: str | None = None
    target: str | None = None


@dataclass
class PipelineResult:
    findings: list[NormalizedFinding] = field(default_factory=list)
    sbom: dict[str, Any] | None = None
    tool_runs: list[ToolRunReport] = field(default_factory=list)
    raw_outputs: dict[str, Any] = field(default_factory=dict)
    ecosystems: list[str] = field(default_factory=list)


@dataclass
class _Job:
    key: str  # identifiant unique (outil + cible)
    adapter: ScannerAdapter | SyftSbom
    target: Target | None = None


def plan_jobs(ws: Workspace, det: Detection, settings: Settings) -> list[_Job]:
    jobs = [
        _Job("semgrep", ADAPTERS["semgrep"]),
        _Job("gitleaks", ADAPTERS["gitleaks"]),
        _Job("trivy-fs", ADAPTERS["trivy-fs"]),
        _Job("syft", SyftSbom()),
    ]
    for req in det.requirements:
        rel = req.relative_to(ws.src).as_posix()
        jobs.append(_Job(f"pip-audit:{rel}", ADAPTERS["pip-audit"], Target(ws.container_path(req), rel)))
    for lockdir in det.npm_lockdirs:
        rel = lockdir.relative_to(ws.src).as_posix() or "."
        jobs.append(_Job(f"npm-audit:{rel}", ADAPTERS["npm-audit"], Target(ws.container_path(lockdir), rel)))
    if det.has_iac:
        jobs += [_Job("checkov", ADAPTERS["checkov"]), _Job("trivy-config", ADAPTERS["trivy-config"])]
    for image in det.base_images:
        jobs.append(_Job(f"trivy-image:{image}", ADAPTERS["trivy-image"], Target(image, image)))
    return jobs


def _fix_paths(findings: list[NormalizedFinding], job: _Job) -> None:
    """Rend les chemins relatifs à la racine du dépôt pour les outils lancés dans un sous-dossier."""
    if job.target is None or job.adapter.name not in ("pip-audit", "npm-audit"):
        if job.adapter.name == "trivy-image" and job.target:
            for f in findings:
                f.file_path = f"image:{job.target.label}"
        return
    label = job.target.label
    for f in findings:
        if job.adapter.name == "pip-audit":
            f.file_path = label
        else:
            f.file_path = "package-lock.json" if label == "." else f"{label}/package-lock.json"


def enrich_npm_versions(src: Path, findings: list[NormalizedFinding]) -> None:
    """npm audit ne fournit pas la version installée : on la lit dans package-lock.json (lockfile v2/v3)."""
    cache: dict[str, dict[str, Any]] = {}
    for f in findings:
        if f.tool != "npm-audit" or not f.file_path or f.installed_version:
            continue
        lock = cache.get(f.file_path)
        if lock is None:
            try:
                lock = json.loads((src / f.file_path).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                lock = {}
            cache[f.file_path] = lock
        pkg = (lock.get("packages") or {}).get(f"node_modules/{f.package}") or {}
        f.installed_version = pkg.get("version") or ((lock.get("dependencies") or {}).get(f.package) or {}).get(
            "version"
        )


async def run_pipeline(
    ws: Workspace,
    runner: ContainerRunner,
    progress: ProgressCb | None = None,
    settings: Settings | None = None,
    detection: Detection | None = None,
) -> PipelineResult:
    settings = settings or get_settings()
    det: Detection = detection if detection is not None else await asyncio.to_thread(detect, ws.src)
    jobs = plan_jobs(ws, det, settings)
    result = PipelineResult(ecosystems=sorted(det.ecosystems))
    sem = asyncio.Semaphore(settings.max_parallel_scanners)

    async def _notify(report: ToolRunReport) -> None:
        if progress:
            await progress(report)

    async def _run(job: _Job) -> ToolRunReport:
        adapter = job.adapter
        category = getattr(adapter, "category", None)
        spec = adapter.build(ws, settings, job.target)
        report = ToolRunReport(
            tool=job.key,
            category=category.value if category else "sbom",
            image=spec.image,
            status="running",
            target=job.target.label if job.target else None,
        )
        async with sem:
            report.started_at = datetime.now(UTC)
            await _notify(report)
            t0 = time.monotonic()
            try:
                run: RunResult = await asyncio.to_thread(runner.run, spec)
                if run.timed_out:
                    raise TimeoutError("scanner timed out")
                ok_codes = getattr(adapter, "ok_exit_codes", {0})
                if run.exit_code not in ok_codes and not run.stdout.strip():
                    raise RuntimeError(f"exit code {run.exit_code}: {run.stderr.strip()[-400:]}")
                if isinstance(adapter, SyftSbom):
                    result.sbom = adapter.parse(run.stdout)
                    report.findings_count = len(result.sbom.get("components") or [])
                else:
                    findings = adapter.parse(run.stdout)
                    _fix_paths(findings, job)
                    for f in findings:
                        f.context = f.context or read_context(ws.src, f)
                        f.job = job.key
                    result.findings.extend(findings)
                    report.findings_count = len(findings)
                    result.raw_outputs[job.key] = json.loads(run.stdout) if run.stdout.strip() else None
                report.status = "success"
            except (ParseError, TimeoutError, RuntimeError, OSError, ValueError) as exc:
                report.status = "failed"
                report.error = str(exc)[:1000]
                log.warning("scanner failed", extra={"event": "scanner_failed", "scan_id": str(ws.scan_id)})
            report.finished_at = datetime.now(UTC)
            report.duration_ms = int((time.monotonic() - t0) * 1000)
            await _notify(report)
            return report

    result.tool_runs = list(await asyncio.gather(*(_run(j) for j in jobs)))
    enrich_npm_versions(ws.src, result.findings)
    for f in result.findings:
        f.finalize()
    result.findings = deduplicate(result.findings)
    return result


def new_scan_id() -> uuid.UUID:
    return uuid.uuid4()

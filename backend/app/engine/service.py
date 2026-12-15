"""Exécution d'un scan de bout en bout avec persistance (appelée par le worker arq)."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import utcnow
from app.db.session import get_sessionmaker
from app.engine import aggregation as agg
from app.engine.adapters import sbom_summary
from app.engine.orchestrator import PipelineResult, ToolRunReport, run_pipeline
from app.engine.runner import ContainerRunner, RunnerError, build_runner
from app.engine.url_validation import InvalidRepoUrl, validate_ref, validate_repo_url
from app.engine.workspace import clone_repository, create_workspace, destroy_workspace
from app.models.finding import Finding, FindingStatus, TriageDecision
from app.models.scan import Scan, ScanArtifact, ScanStatus, ScanToolRun, ToolStatus

log = logging.getLogger("secforge.scan")


async def _previous_completed_scan(session: AsyncSession, scan: Scan) -> Scan | None:
    return await session.scalar(
        select(Scan)
        .where(
            Scan.project_id == scan.project_id,
            Scan.status == ScanStatus.completed,
            Scan.id != scan.id,
            Scan.created_at <= scan.created_at,
        )
        .order_by(Scan.created_at.desc())
        .limit(1)
    )


async def persist_results(session: AsyncSession, scan: Scan, result: PipelineResult) -> None:
    """Enregistre findings + artefacts, hérite first_seen / décisions de triage, calcule agrégats et tendance."""
    now = utcnow()
    artifact_ids: dict[str, uuid.UUID] = {}
    for tool, raw in result.raw_outputs.items():
        if raw is None:
            continue
        payload = json.dumps(raw)
        if len(payload) > 20_000_000:
            continue
        art = ScanArtifact(scan_id=scan.id, kind=f"raw:{tool}"[:40], content=raw, size_bytes=len(payload))
        session.add(art)
        await session.flush()
        artifact_ids[tool] = art.id
    if result.sbom:
        session.add(
            ScanArtifact(
                scan_id=scan.id, kind="sbom_cyclonedx", content=result.sbom, size_bytes=len(json.dumps(result.sbom))
            )
        )

    fps = [f.fingerprint for f in result.findings]
    first_seen: dict[str, datetime] = {}
    if fps:
        rows = await session.execute(
            select(Finding.fingerprint, Finding.first_seen).where(
                Finding.project_id == scan.project_id, Finding.fingerprint.in_(fps)
            )
        )
        for fp, seen in rows:
            if fp not in first_seen or seen < first_seen[fp]:
                first_seen[fp] = seen
    decisions = {
        d.fingerprint: d
        for d in (
            await session.scalars(select(TriageDecision).where(TriageDecision.project_id == scan.project_id))
        ).all()
    }
    rows_out: list[Finding] = []
    for nf in result.findings:
        decision = decisions.get(nf.fingerprint)
        status = FindingStatus.open
        if decision is not None:
            expires = decision.expires_at
            if expires is not None and expires.tzinfo is None:
                expires = expires.replace(tzinfo=UTC)
            # Une exception (accepted) expirée redevient « open » : l'acceptation du risque est temporaire.
            status = FindingStatus.open if expires is not None and expires < now else decision.status
            if status == FindingStatus.fixed:
                status = FindingStatus.open  # marqué corrigé mais toujours présent => réouverture
        art_id = artifact_ids.get(nf.job)
        row = Finding(
            scan_id=scan.id,
            project_id=scan.project_id,
            tool=nf.tool,
            tools=nf.tools,
            category=nf.category,
            severity=nf.severity,
            rule_id=nf.rule_id[:255],
            title=nf.title,
            description=nf.description,
            remediation=nf.remediation,
            file_path=nf.file_path,
            line=nf.line,
            cwe=nf.cwe,
            owasp_top10_2021=nf.owasp_top10_2021,
            package=nf.package,
            installed_version=nf.installed_version,
            fixed_version=nf.fixed_version,
            references=nf.references,
            fingerprint=nf.fingerprint,
            first_seen=first_seen.get(nf.fingerprint, now),
            last_seen=now,
            status=status,
            raw_ref=f"{art_id}#{nf.raw_index}" if art_id is not None and nf.raw_index is not None else None,
        )
        rows_out.append(row)
    session.add_all(rows_out)

    previous = await _previous_completed_scan(session, scan)
    prev_fps: set[str] | None = None
    if previous is not None:
        prev_fps = set((await session.scalars(select(Finding.fingerprint).where(Finding.scan_id == previous.id))).all())
    trend = agg.compute_trend(set(fps), prev_fps)
    scan.previous_scan_id = previous.id if previous else None
    scan.trend = {**trend.as_dict(), "sbom": sbom_summary(result.sbom) if result.sbom else None}
    scan.severity_counts = agg.severity_counts(rows_out)
    scan.category_counts = agg.category_counts(rows_out)
    scan.owasp_counts = agg.owasp_counts(rows_out)
    scan.risk_score = agg.risk_score(rows_out)
    scan.risk_grade = agg.risk_grade(scan.risk_score)
    scan.gate = agg.evaluate_gate(rows_out)
    scan.ecosystems = result.ecosystems


async def complete_scan(session: AsyncSession, scan: Scan, result: PipelineResult, commit_sha: str | None) -> None:
    """Persiste le résultat d'un pipeline (local ou distant), fixe le statut final et alimente le SOC."""
    scan.commit_sha = commit_sha
    await persist_results(session, scan, result)
    ok = [r for r in result.tool_runs if r.status == "success"]
    scan.status = ScanStatus.completed if ok else ScanStatus.failed
    if not ok:
        scan.error = "all scanners failed"
    scan.finished_at = utcnow()
    await session.commit()
    if scan.status == ScanStatus.completed:
        from app.soc.service import alerts_from_scan

        await alerts_from_scan(session, scan)
        await session.commit()


def tool_run_rows(scan_id: uuid.UUID, runs: list[ToolRunReport]) -> list[ScanToolRun]:
    """Lignes ScanToolRun pour les exécutions rapportées en bloc (exécuteur distant)."""
    return [
        ScanToolRun(
            scan_id=scan_id,
            tool=r.tool[:40],
            category=r.category[:20],
            image=r.image[:200],
            status=ToolStatus(r.status),
            started_at=r.started_at,
            finished_at=r.finished_at,
            duration_ms=r.duration_ms,
            findings_count=r.findings_count,
            error=(r.error or None) and r.error[:2000],
        )
        for r in runs
    ]


async def execute_scan(scan_id: uuid.UUID, runner: ContainerRunner | None = None) -> None:
    runner = runner or build_runner()
    maker = get_sessionmaker()
    async with maker() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None or scan.status not in (ScanStatus.queued, ScanStatus.failed):
            return
        scan.status = ScanStatus.running
        scan.started_at = utcnow()
        scan.error = None
        await session.commit()

    tool_rows: dict[str, uuid.UUID] = {}
    lock = asyncio.Lock()

    async def progress(report: ToolRunReport) -> None:
        async with lock, maker() as s:
            row_id = tool_rows.get(report.tool)
            row = await s.get(ScanToolRun, row_id) if row_id else None
            if row is None:
                row = ScanToolRun(scan_id=scan_id, tool=report.tool[:40], category=report.category, image=report.image)
                s.add(row)
            row.status = ToolStatus(report.status)
            row.started_at = report.started_at
            row.finished_at = report.finished_at
            row.duration_ms = report.duration_ms
            row.findings_count = report.findings_count
            row.error = report.error
            await s.commit()
            tool_rows[report.tool] = row.id

    ws = None
    try:
        repo = await asyncio.to_thread(validate_repo_url, scan.repo_url)  # re-validation au moment du clone
        ref = validate_ref(scan.ref)
        ws = await asyncio.to_thread(create_workspace, scan_id)
        commit_sha = await asyncio.to_thread(clone_repository, runner, ws, repo, ref)
        result = await run_pipeline(ws, runner, progress)
        async with maker() as session:
            scan = await session.get(Scan, scan_id)
            assert scan is not None
            await complete_scan(session, scan, result, commit_sha)
        log.info("scan completed", extra={"event": "scan_completed", "scan_id": str(scan_id)})
    except (InvalidRepoUrl, RunnerError, OSError, TimeoutError) as exc:
        await _fail(scan_id, f"{type(exc).__name__}: {exc}")
    except Exception as exc:  # garde-fou : un scan ne doit jamais rester « running »
        log.exception("scan crashed", extra={"event": "scan_crashed", "scan_id": str(scan_id)})
        await _fail(scan_id, f"internal error: {type(exc).__name__}")
        raise
    finally:
        if ws is not None:
            await asyncio.to_thread(destroy_workspace, ws)


async def _fail(scan_id: uuid.UUID, message: str) -> None:
    async with get_sessionmaker()() as session:
        scan = await session.get(Scan, scan_id)
        if scan is not None:
            scan.status = ScanStatus.failed
            scan.error = message[:2000]
            scan.finished_at = utcnow()
            await session.commit()

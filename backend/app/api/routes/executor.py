"""API de l'exécuteur distant (GitHub Actions) — mode `SECFORGE_EXECUTOR=github`.

Flux : le workflow `scan-executor.yml` (déclenché à la soumission d'un scan, ou par son cron) réclame les
scans en file (`claim` : queued -> running, atomique), les exécute avec le même moteur que le worker
(clone durci + scanners en conteneurs sur le runner éphémère), puis renvoie le résultat compressé
(`result`) ou l'erreur (`fail`). `maintenance` applique les règles SOC à fenêtre et clôt les scans
abandonnés. Toutes ces routes exigent un jeton OIDC GitHub émis pour ce dépôt, ce workflow et cette branche.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.api.deps import SessionDep
from app.core.config import get_settings
from app.core.errors import AppError
from app.core.github_oidc import ExecutorIdentity, GitHubOIDCVerifier, OIDCError, get_verifier
from app.db.base import utcnow
from app.engine import remote
from app.engine.service import complete_scan, tool_run_rows
from app.models.remediation import Remediation, RemediationStatus
from app.models.scan import Scan, ScanStatus

log = logging.getLogger("secforge.executor")
router = APIRouter(prefix="/executor", tags=["executor"])
_bearer = HTTPBearer(auto_error=False)


async def executor_identity(
    creds: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    verifier: Annotated[GitHubOIDCVerifier, Depends(get_verifier)],
) -> ExecutorIdentity:
    if get_settings().executor != "github":
        raise AppError(404, "not_found")
    if creds is None or creds.scheme.lower() != "bearer":
        raise AppError(401, "not_authenticated", headers={"WWW-Authenticate": "Bearer"})
    try:
        identity = await verifier.verify(creds.credentials)
    except OIDCError as exc:
        log.warning("executor token rejected", extra={"event": "executor_auth_failed", "reason": str(exc)})
        raise AppError(401, "not_authenticated") from exc
    return identity


Executor = Annotated[ExecutorIdentity, Depends(executor_identity)]


class ClaimRequest(BaseModel):
    scan_id: uuid.UUID | None = None
    limit: int = Field(default=2, ge=1, le=5)


class ClaimedScan(BaseModel):
    scan_id: uuid.UUID
    repo_url: str
    ref: str | None


class FailRequest(BaseModel):
    error: str = Field(min_length=1, max_length=2000)


class RemediationClaimRequest(BaseModel):
    remediation_id: uuid.UUID


class RemediationClaim(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    repo_url: str
    scan_url: str | None
    items: list[dict[str, Any]]


class RemediationReport(BaseModel):
    status: Literal["completed", "no_changes", "failed"]
    branch: str | None = Field(default=None, max_length=120, pattern=r"^secforge/fix-[0-9a-f]{8}$")
    pr_url: str | None = Field(default=None, max_length=300, pattern=r"^https://github\.com/[\w.-]+/[\w.-]+/pull/\d+$")
    summary: dict[str, list[dict[str, str]]] = Field(default_factory=dict)
    error: str | None = Field(default=None, max_length=1000)


class MaintenanceReport(BaseModel):
    alerts_created: int
    stale_scans_failed: int


async def _running_scan(session: SessionDep, scan_id: uuid.UUID) -> Scan:
    scan = await session.get(Scan, scan_id)
    if scan is None:
        raise AppError(404, "not_found")
    if scan.status != ScanStatus.running:
        raise AppError(409, "scan_not_running")
    return scan


@router.post("/claim", response_model=list[ClaimedScan])
async def claim(body: ClaimRequest, session: SessionDep, identity: Executor) -> list[ClaimedScan]:
    query = select(Scan).where(Scan.status == ScanStatus.queued)
    if body.scan_id is not None:
        query = query.where(Scan.id == body.scan_id)
    query = query.order_by(Scan.created_at).limit(body.limit).with_for_update(skip_locked=True)
    scans = list((await session.scalars(query)).all())
    now = utcnow()
    for scan in scans:
        scan.status = ScanStatus.running
        scan.started_at = now
        scan.error = None
    await session.commit()
    if scans:
        log.info(
            "scans claimed",
            extra={"event": "executor_claim", "count": len(scans), "run_id": identity.run_id},
        )
    return [ClaimedScan(scan_id=s.id, repo_url=s.repo_url, ref=s.ref) for s in scans]


@router.post("/scans/{scan_id}/result", status_code=204, response_class=Response, response_model=None)
async def submit_result(scan_id: uuid.UUID, request: Request, session: SessionDep, identity: Executor) -> None:
    blob = await request.body()
    if len(blob) > remote.MAX_COMPRESSED_BYTES * 2:
        raise AppError(413, "payload_too_large")
    try:
        result, commit_sha = await asyncio.to_thread(remote.decode, blob)
    except remote.PayloadError as exc:
        raise AppError(422, "invalid_payload") from exc
    scan = await _running_scan(session, scan_id)
    session.add_all(tool_run_rows(scan.id, result.tool_runs))
    await complete_scan(session, scan, result, commit_sha)
    log.info(
        "remote scan completed",
        extra={"event": "scan_completed", "scan_id": str(scan_id), "run_id": identity.run_id},
    )


@router.post("/scans/{scan_id}/fail", status_code=204, response_class=Response, response_model=None)
async def submit_failure(scan_id: uuid.UUID, body: FailRequest, session: SessionDep, identity: Executor) -> None:
    scan = await _running_scan(session, scan_id)
    scan.status = ScanStatus.failed
    scan.error = body.error
    scan.finished_at = utcnow()
    await session.commit()


@router.post("/remediations/claim", response_model=RemediationClaim | None)
async def claim_remediation(
    body: RemediationClaimRequest, session: SessionDep, identity: Executor
) -> RemediationClaim | None:
    remediation = await session.scalar(
        select(Remediation)
        .where(Remediation.id == body.remediation_id, Remediation.status == RemediationStatus.queued)
        .with_for_update(skip_locked=True)
    )
    if remediation is None:
        return None
    scan = await session.get(Scan, remediation.scan_id)
    if scan is None:
        return None
    remediation.status = RemediationStatus.running
    remediation.started_at = utcnow()
    await session.commit()
    ui = next((o for o in get_settings().cors_origins if o.startswith("https://")), None)
    return RemediationClaim(
        id=remediation.id,
        scan_id=scan.id,
        repo_url=scan.repo_url,
        scan_url=f"{ui}/scans/{scan.id}" if ui else None,
        items=remediation.items,
    )


@router.post("/remediations/{remediation_id}/result", status_code=204, response_class=Response, response_model=None)
async def remediation_result(
    remediation_id: uuid.UUID, body: RemediationReport, session: SessionDep, identity: Executor
) -> None:
    remediation = await session.get(Remediation, remediation_id)
    if remediation is None:
        raise AppError(404, "not_found")
    if remediation.status != RemediationStatus.running:
        raise AppError(409, "scan_not_running")
    remediation.status = RemediationStatus(body.status)
    remediation.branch = body.branch
    remediation.pr_url = body.pr_url if body.status == "completed" else None
    remediation.summary = {
        k: [{kk: str(vv)[:300] for kk, vv in entry.items()} for entry in v[:500]]
        for k, v in body.summary.items()
        if k in ("applied", "skipped")
    }
    remediation.error = body.error
    remediation.finished_at = utcnow()
    await session.commit()


@router.post("/maintenance", response_model=MaintenanceReport)
async def maintenance(session: SessionDep, identity: Executor) -> MaintenanceReport:
    from app.soc.service import run_window_rules

    created = await run_window_rules(session)
    limit = utcnow() - timedelta(minutes=get_settings().executor_stale_minutes)
    stale = list(
        (await session.scalars(select(Scan).where(Scan.status == ScanStatus.running, Scan.started_at < limit))).all()
    )
    for scan in stale:
        scan.status = ScanStatus.failed
        scan.error = "executor timeout: no result received"
        scan.finished_at = utcnow()
    await session.commit()
    return MaintenanceReport(alerts_created=created, stale_scans_failed=len(stale))

"""Corrections automatiques demandées par l'utilisateur (exécutées par GitHub Actions)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select

from app.api.access import get_scan
from app.api.deps import CurrentUser, SessionDep
from app.core.config import get_settings
from app.core.errors import AppError
from app.core.ratelimit import RateLimit, client_ip
from app.models.audit import AuditLog
from app.models.finding import Finding, FindingStatus
from app.models.remediation import Remediation, RemediationStatus
from app.remediation.planner import plan_item
from app.schemas.scans import RemediationCreate, RemediationOut
from app.worker.queue import dispatch_workflow

router = APIRouter(tags=["remediations"])
FIXABLE_STATUSES = (FindingStatus.open, FindingStatus.triaged)


@router.post(
    "/scans/{scan_id}/remediations",
    response_model=RemediationOut,
    status_code=202,
    dependencies=[Depends(RateLimit("remediation", get_settings().rate_limit_scan))],
)
async def create_remediation(
    scan_id: uuid.UUID, body: RemediationCreate, request: Request, session: SessionDep, user: CurrentUser
) -> Remediation:
    settings = get_settings()
    if settings.executor != "github":
        raise AppError(409, "remediation_unavailable")
    scan = await get_scan(session, user, scan_id)
    busy = await session.scalar(
        select(Remediation.id).where(
            Remediation.scan_id == scan.id,
            Remediation.status.in_([RemediationStatus.queued, RemediationStatus.running]),
        )
    )
    if busy is not None:
        raise AppError(409, "remediation_in_progress")
    query = select(Finding).where(Finding.scan_id == scan.id, Finding.status.in_(FIXABLE_STATUSES))
    if body.finding_ids:
        query = query.where(Finding.id.in_(body.finding_ids))
    items = [item for f in (await session.scalars(query)).all() if (item := plan_item(f)) is not None]
    if not items:
        raise AppError(422, "nothing_to_fix")
    remediation = Remediation(
        scan_id=scan.id, project_id=scan.project_id, requested_by=user.id, items=items, summary={}
    )
    session.add(remediation)
    session.add(
        AuditLog(
            user_id=user.id,
            action="remediation_requested",
            target_type="scan",
            target_id=str(scan.id),
            ip=client_ip(request),
            details={"items": len(items)},
        )
    )
    await session.commit()
    await session.refresh(remediation)
    await dispatch_workflow({"remediation_id": str(remediation.id)}, settings)
    return remediation


@router.get("/scans/{scan_id}/remediations", response_model=list[RemediationOut])
async def list_remediations(scan_id: uuid.UUID, session: SessionDep, user: CurrentUser) -> list[Remediation]:
    scan = await get_scan(session, user, scan_id)
    rows = await session.scalars(
        select(Remediation).where(Remediation.scan_id == scan.id).order_by(Remediation.created_at.desc()).limit(20)
    )
    return list(rows.all())

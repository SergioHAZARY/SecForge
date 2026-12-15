"""Soumission et suivi des scans."""

from __future__ import annotations

import asyncio
import uuid

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select

from app.api.access import get_project, get_scan, visible_projects
from app.api.audit import audit
from app.api.deps import CurrentUser, SessionDep
from app.core.config import get_settings
from app.core.errors import AppError
from app.core.ratelimit import RateLimit
from app.engine.url_validation import InvalidRepoUrl, validate_ref, validate_repo_url
from app.models.project import Project
from app.models.scan import Scan, ScanArtifact, ScanStatus, ScanToolRun
from app.schemas.scans import ScanCreate, ScanDetail, ScanOut, ToolRunOut
from app.worker.queue import enqueue_scan

router = APIRouter(prefix="/scans", tags=["scans"])


async def _create_scan(
    session: SessionDep, request: Request, user: CurrentUser, repo_url: str, ref: str | None
) -> Scan:
    try:
        repo = await asyncio.to_thread(validate_repo_url, repo_url)
        ref = validate_ref(ref)
    except InvalidRepoUrl as exc:
        raise AppError(422, "invalid_repo_url", reason=exc.reason) from exc
    project = await session.scalar(select(Project).where(Project.owner_id == user.id, Project.repo_url == repo.url))
    if project is None:
        project = Project(owner_id=user.id, name=repo.display_name[:200], repo_url=repo.url)
        session.add(project)
        await session.flush()
    scan = Scan(project_id=project.id, requested_by=user.id, repo_url=repo.url, ref=ref)
    session.add(scan)
    await session.flush()
    await audit(session, request, "scan.submit", user.id, "scan", str(scan.id), {"repo": repo.url, "ref": ref})
    await session.commit()
    return scan


@router.post(
    "",
    status_code=202,
    response_model=ScanOut,
    dependencies=[Depends(RateLimit("scan", get_settings().rate_limit_scan))],
)
async def submit_scan(data: ScanCreate, request: Request, session: SessionDep, user: CurrentUser) -> Scan:
    scan = await _create_scan(session, request, user, data.repo_url, data.ref)
    await enqueue_scan(scan.id)
    await session.refresh(scan)
    return scan


@router.post(
    "/{scan_id}/rescan",
    status_code=202,
    response_model=ScanOut,
    dependencies=[Depends(RateLimit("scan", get_settings().rate_limit_scan))],
)
async def rescan(scan_id: uuid.UUID, request: Request, session: SessionDep, user: CurrentUser) -> Scan:
    previous = await get_scan(session, user, scan_id)
    project = await get_project(session, user, previous.project_id)
    scan = Scan(project_id=project.id, requested_by=user.id, repo_url=project.repo_url, ref=previous.ref)
    session.add(scan)
    await audit(session, request, "scan.rescan", user.id, "scan", str(scan_id))
    await session.commit()
    await enqueue_scan(scan.id)
    await session.refresh(scan)
    return scan


@router.get("", response_model=list[ScanOut])
async def list_scans(
    session: SessionDep,
    user: CurrentUser,
    project_id: uuid.UUID | None = None,
    status: ScanStatus | None = None,
    limit: int = Query(50, ge=1, le=200),
) -> list[Scan]:
    q = select(Scan).where(Scan.project_id.in_(visible_projects(user)))
    if project_id:
        q = q.where(Scan.project_id == project_id)
    if status:
        q = q.where(Scan.status == status)
    return list((await session.scalars(q.order_by(Scan.created_at.desc()).limit(limit))).all())


@router.get("/{scan_id}", response_model=ScanDetail)
async def scan_detail(scan_id: uuid.UUID, session: SessionDep, user: CurrentUser) -> ScanDetail:
    scan = await get_scan(session, user, scan_id)
    runs = (
        await session.scalars(select(ScanToolRun).where(ScanToolRun.scan_id == scan.id).order_by(ScanToolRun.tool))
    ).all()
    return ScanDetail.model_validate(scan).model_copy(
        update={"tool_runs": [ToolRunOut.model_validate(r) for r in runs]}
    )


@router.get("/{scan_id}/sbom")
async def download_sbom(scan_id: uuid.UUID, session: SessionDep, user: CurrentUser) -> JSONResponse:
    scan = await get_scan(session, user, scan_id)
    art = await session.scalar(
        select(ScanArtifact).where(ScanArtifact.scan_id == scan.id, ScanArtifact.kind == "sbom_cyclonedx")
    )
    if art is None:
        raise AppError(404, "sbom_unavailable")
    return JSONResponse(
        art.content,
        media_type="application/vnd.cyclonedx+json",
        headers={"Content-Disposition": f'attachment; filename="sbom-{scan.id}.cdx.json"'},
    )

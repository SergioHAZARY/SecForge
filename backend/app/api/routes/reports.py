"""Export du rapport d'un scan : JSON, SARIF, HTML, PDF."""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Query
from fastapi.responses import HTMLResponse, JSONResponse, Response
from sqlalchemy import select

from app.api.access import get_project, get_scan
from app.api.deps import CurrentUser, SessionDep, lang
from app.core.errors import AppError
from app.models.finding import Finding
from app.models.scan import ScanStatus
from app.reports.builders import build_html, build_json, build_pdf, build_sarif

router = APIRouter(tags=["reports"])


@router.get("/scans/{scan_id}/report")
async def export_report(
    scan_id: uuid.UUID,
    session: SessionDep,
    user: CurrentUser,
    format: Literal["json", "sarif", "html", "pdf"] = Query("json"),
    language: str = Depends(lang),
) -> Response:
    scan = await get_scan(session, user, scan_id)
    if scan.status != ScanStatus.completed:
        raise AppError(409, "scan_not_finished")
    project = await get_project(session, user, scan.project_id)
    findings = list((await session.scalars(select(Finding).where(Finding.scan_id == scan.id))).all())
    name = f"secforge-{project.name.replace('/', '_')}-{str(scan.id)[:8]}"
    if format == "json":
        return JSONResponse(
            build_json(project, scan, findings), headers={"Content-Disposition": f'attachment; filename="{name}.json"'}
        )
    if format == "sarif":
        return JSONResponse(
            build_sarif(project, scan, findings),
            media_type="application/sarif+json",
            headers={"Content-Disposition": f'attachment; filename="{name}.sarif"'},
        )
    if format == "html":
        resp = HTMLResponse(
            build_html(project, scan, findings, language),
            headers={"Content-Disposition": f'attachment; filename="{name}.html"'},
        )
        # Rapport autonome : styles inline autorisés, aucun script.
        resp.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'"
        return resp
    return Response(
        build_pdf(project, scan, findings, language),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{name}.pdf"'},
    )

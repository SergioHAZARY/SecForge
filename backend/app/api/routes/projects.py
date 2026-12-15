"""Projets (dépôts) et tableau de bord consolidé."""

from __future__ import annotations

import uuid
from collections import Counter
from typing import Any

from fastapi import APIRouter, Request, Response
from sqlalchemy import func, select

from app.api.access import get_project, visible_projects
from app.api.audit import audit
from app.api.deps import CurrentUser, SessionDep
from app.models.project import Project
from app.models.scan import Scan, ScanStatus
from app.models.soc import Alert, AlertStatus, Incident, IncidentStatus
from app.schemas.scans import ProjectDetail, ProjectOut, ScanOut, TrendPoint

router = APIRouter(tags=["projects"])


async def _latest_scans(session: SessionDep, project_ids: list[uuid.UUID]) -> dict[uuid.UUID, Scan]:
    if not project_ids:
        return {}
    scans = (
        await session.scalars(select(Scan).where(Scan.project_id.in_(project_ids)).order_by(Scan.created_at.desc()))
    ).all()
    latest: dict[uuid.UUID, Scan] = {}
    for s in scans:
        latest.setdefault(s.project_id, s)
    return latest


@router.get("/projects", response_model=list[ProjectOut])
async def list_projects(session: SessionDep, user: CurrentUser) -> list[ProjectOut]:
    projects = (
        await session.scalars(
            select(Project).where(Project.id.in_(visible_projects(user))).order_by(Project.created_at.desc())
        )
    ).all()
    ids = [p.id for p in projects]
    latest = await _latest_scans(session, ids)
    counts: dict[uuid.UUID, int] = {}
    if ids:
        rows = await session.execute(
            select(Scan.project_id, func.count()).where(Scan.project_id.in_(ids)).group_by(Scan.project_id)
        )
        counts = {pid: int(n) for pid, n in rows.all()}
    return [
        ProjectOut.model_validate(p).model_copy(
            update={
                "last_scan": ScanOut.model_validate(latest[p.id]) if p.id in latest else None,
                "scans_count": counts.get(p.id, 0),
            }
        )
        for p in projects
    ]


@router.get("/projects/{project_id}", response_model=ProjectDetail)
async def project_detail(project_id: uuid.UUID, session: SessionDep, user: CurrentUser) -> ProjectDetail:
    project = await get_project(session, user, project_id)
    scans = (
        await session.scalars(
            select(Scan).where(Scan.project_id == project.id).order_by(Scan.created_at.desc()).limit(100)
        )
    ).all()
    history = [
        TrendPoint(
            scan_id=s.id,
            created_at=s.created_at,
            risk_score=s.risk_score,
            gate=s.gate,
            severity_counts=s.severity_counts or {},
            new=(s.trend or {}).get("new", 0),
            resolved=(s.trend or {}).get("resolved", 0),
        )
        for s in reversed(scans)
        if s.status == ScanStatus.completed
    ]
    return ProjectDetail.model_validate(project).model_copy(
        update={
            "scans": [ScanOut.model_validate(s) for s in scans],
            "history": history,
            "scans_count": len(scans),
            "last_scan": ScanOut.model_validate(scans[0]) if scans else None,
        }
    )


@router.delete("/projects/{project_id}", status_code=204, response_class=Response, response_model=None)
async def delete_project(project_id: uuid.UUID, request: Request, session: SessionDep, user: CurrentUser) -> None:
    project = await get_project(session, user, project_id)
    await session.delete(project)
    await audit(session, request, "project.delete", user.id, "project", str(project_id))
    await session.commit()


@router.get("/dashboard")
async def dashboard(session: SessionDep, user: CurrentUser) -> dict[str, Any]:
    projects = (await session.scalars(select(Project).where(Project.id.in_(visible_projects(user))))).all()
    ids = [p.id for p in projects]
    latest = await _latest_scans(session, ids)
    completed = [s for s in latest.values() if s.status == ScanStatus.completed]
    sev: Counter[str] = Counter()
    cats: Counter[str] = Counter()
    owasp: Counter[str] = Counter()
    for s in completed:
        sev.update(s.severity_counts or {})
        cats.update(s.category_counts or {})
        owasp.update(s.owasp_counts or {})
    recent = (
        (
            await session.scalars(
                select(Scan).where(Scan.project_id.in_(ids)).order_by(Scan.created_at.desc()).limit(10)
            )
        ).all()
        if ids
        else []
    )
    timeline = (
        (
            await session.scalars(
                select(Scan)
                .where(Scan.project_id.in_(ids), Scan.status == ScanStatus.completed)
                .order_by(Scan.created_at.desc())
                .limit(60)
            )
        ).all()
        if ids
        else []
    )
    names = {p.id: p.name for p in projects}
    result: dict[str, Any] = {
        "projects": len(projects),
        "scans_total": (await session.scalar(select(func.count()).select_from(Scan).where(Scan.project_id.in_(ids))))
        if ids
        else 0,
        "open_by_severity": {k: sev.get(k, 0) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")},
        "open_by_category": dict(cats),
        "owasp": dict(sorted(owasp.items())),
        "gates": dict(Counter(s.gate.value for s in completed if s.gate)),
        "avg_risk": round(sum(s.risk_score or 0 for s in completed) / len(completed)) if completed else 0,
        "top_risky": sorted(
            (
                {
                    "project_id": str(s.project_id),
                    "name": names.get(s.project_id, ""),
                    "risk_score": s.risk_score,
                    "risk_grade": s.risk_grade,
                    "gate": s.gate,
                    "scan_id": str(s.id),
                }
                for s in completed
            ),
            key=lambda x: -int(x["risk_score"] or 0),
        )[:5],
        "recent_scans": [
            ScanOut.model_validate(s).model_dump(mode="json") | {"project_name": names.get(s.project_id)}
            for s in recent
        ],
        "risk_timeline": [
            {
                "date": s.created_at.isoformat(),
                "risk_score": s.risk_score,
                "project": names.get(s.project_id),
                **(s.severity_counts or {}),
            }
            for s in reversed(timeline)
        ],
    }
    if user.effective_soc_level >= 1:
        open_alerts = Counter(
            (
                await session.scalars(
                    select(Alert.severity).where(
                        Alert.status.in_([AlertStatus.new, AlertStatus.in_progress, AlertStatus.escalated])
                    )
                )
            ).all()
        )
        result["soc"] = {
            "open_alerts": dict(open_alerts),
            "open_incidents": await session.scalar(
                select(func.count()).select_from(Incident).where(Incident.status != IncidentStatus.closed)
            ),
        }
    return result

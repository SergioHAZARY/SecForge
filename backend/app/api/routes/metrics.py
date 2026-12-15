"""Métriques Prometheus calculées depuis la base (cohérentes quel que soit le nombre de workers)."""

from __future__ import annotations

import hmac
import time
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from fastapi.security import HTTPAuthorizationCredentials
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Gauge, generate_latest
from sqlalchemy import func, select

from app.api.deps import SessionDep, bearer, get_current_user
from app.core.config import get_settings
from app.core.errors import AppError
from app.models.finding import Finding
from app.models.scan import Scan, ScanStatus, ScanToolRun
from app.models.soc import Alert, Incident, IncidentStatus
from app.models.user import Role

router = APIRouter(tags=["metrics"])
_CACHE: dict[str, tuple[float, bytes]] = {}


async def _authorize(
    request: Request, session: SessionDep, creds: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]
) -> None:
    token = get_settings().metrics_token
    if token and creds and hmac.compare_digest(creds.credentials, token.get_secret_value()):
        return
    user = await get_current_user(session, creds)  # sinon : JWT administrateur
    if user.role != Role.admin:
        raise AppError(403, "forbidden")


@router.get("/metrics", dependencies=[Depends(_authorize)])
async def prometheus_metrics(session: SessionDep) -> Response:
    cached = _CACHE.get("m")
    if cached and time.monotonic() - cached[0] < 15:
        return Response(cached[1], media_type=CONTENT_TYPE_LATEST)
    reg = CollectorRegistry()
    scans = Gauge("secforge_scans_total", "Nombre de scans par statut", ["status"], registry=reg)
    for status, n in (await session.execute(select(Scan.status, func.count()).group_by(Scan.status))).all():
        scans.labels(status=status.value).set(n)
    duration = Gauge("secforge_scan_duration_seconds", "Durée des scans terminés (24 h)", ["stat"], registry=reg)
    rows = (
        await session.execute(
            select(Scan.started_at, Scan.finished_at)
            .where(Scan.status == ScanStatus.completed, Scan.finished_at.is_not(None))
            .order_by(Scan.finished_at.desc())
            .limit(500)
        )
    ).all()
    secs = sorted((f - s).total_seconds() for s, f in rows if s and f)
    if secs:
        duration.labels(stat="avg").set(sum(secs) / len(secs))
        duration.labels(stat="p95").set(secs[min(len(secs) - 1, int(len(secs) * 0.95))])
        duration.labels(stat="max").set(secs[-1])
    findings = Gauge(
        "secforge_findings_open",
        "Findings actifs (dernier scan de chaque projet)",
        ["severity", "category"],
        registry=reg,
    )
    latest = (
        select(Scan.project_id, func.max(Scan.created_at).label("m"))
        .where(Scan.status == ScanStatus.completed)
        .group_by(Scan.project_id)
        .subquery()
    )
    latest_ids = select(Scan.id).join(
        latest, (Scan.project_id == latest.c.project_id) & (Scan.created_at == latest.c.m)
    )
    for sev, cat, n in (
        await session.execute(
            select(Finding.severity, Finding.category, func.count())
            .where(Finding.scan_id.in_(latest_ids), Finding.status.in_(["open", "triaged"]))
            .group_by(Finding.severity, Finding.category)
        )
    ).all():
        findings.labels(severity=sev.value, category=cat.value).set(n)
    tools = Gauge(
        "secforge_scanner_runs_total", "Exécutions de scanners par outil et statut", ["tool", "status"], registry=reg
    )
    for tool, tool_status, n in (
        await session.execute(
            select(ScanToolRun.tool, ScanToolRun.status, func.count()).group_by(ScanToolRun.tool, ScanToolRun.status)
        )
    ).all():
        tools.labels(tool=tool.split(":")[0], status=tool_status.value).inc(n)
    alerts = Gauge("secforge_soc_alerts", "Alertes SOC par statut et sévérité", ["status", "severity"], registry=reg)
    for alert_status, alert_sev, n in (
        await session.execute(select(Alert.status, Alert.severity, func.count()).group_by(Alert.status, Alert.severity))
    ).all():
        alerts.labels(status=alert_status.value, severity=alert_sev).set(n)
    inc = Gauge("secforge_soc_incidents_open", "Incidents ouverts", registry=reg)
    inc.set(
        await session.scalar(select(func.count()).select_from(Incident).where(Incident.status != IncidentStatus.closed))
        or 0
    )
    body = generate_latest(reg)
    _CACHE["m"] = (time.monotonic(), body)
    return Response(body, media_type=CONTENT_TYPE_LATEST)

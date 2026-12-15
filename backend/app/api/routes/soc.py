"""API du SOC : alertes (N1), incidents (N2), règles et threat hunting (N3), ingestion, métriques."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import func, or_, select

from app.api.audit import audit
from app.api.deps import SessionDep, SocL1, SocL2, SocL3, lang
from app.core.errors import AppError
from app.db.base import utcnow
from app.models.soc import (
    Alert,
    AlertStatus,
    DetectionRule,
    Incident,
    IncidentEvent,
    IncidentStatus,
    IncidentTask,
    LogEvent,
    Observable,
    RuleKind,
)
from app.schemas.soc import (
    AlertDetail,
    AlertOut,
    AlertPage,
    AlertStatusIn,
    CommentIn,
    EscalateIn,
    EventIn,
    EventOut,
    HuntIn,
    IncidentCreate,
    IncidentDetail,
    IncidentOut,
    IncidentUpdate,
    IngestIn,
    ObservableIn,
    ObservableOut,
    RuleIn,
    RuleOut,
    RuleTestIn,
    RuleUpdate,
    TaskOut,
    TimelineOut,
)
from app.soc import mitre
from app.soc import service as soc
from app.soc.parsers import ParsedEvent, parse_text
from app.soc.playbooks import PLAYBOOKS, render_playbook
from app.soc.rules import CompiledRule, RuleError

router = APIRouter(prefix="/soc", tags=["soc"])

SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


# --- Ingestion ---------------------------------------------------------------------------------------------


@router.post("/ingest")
async def ingest_logs(data: IngestIn, request: Request, session: SessionDep, user: SocL1) -> dict[str, Any]:
    events, rejected = parse_text(data.content, data.format, data.host)
    result = await soc.ingest_events(session, events, data.project_id)
    await audit(session, request, "soc.ingest", user.id, details={"stored": result["stored"], "rejected": rejected})
    await session.commit()
    return {**result, "rejected_lines": rejected}


@router.post("/events")
async def ingest_json_events(
    events: list[EventIn], request: Request, session: SessionDep, user: SocL1
) -> dict[str, Any]:
    if len(events) > 10_000:
        raise AppError(413, "rate_limited")
    now = utcnow()
    parsed = [
        ParsedEvent(
            source=e.source,
            category=e.category,
            timestamp=e.timestamp or now,
            host=e.host,
            src_ip=e.src_ip,
            user=e.user,
            action=e.action,
            outcome=e.outcome,
            message=e.message,
            fields=e.fields,
        )
        for e in events
    ]
    result = await soc.ingest_events(session, parsed)
    await session.commit()
    return result


@router.get("/events", response_model=list[EventOut])
async def list_events(
    session: SessionDep,
    _: SocL1,
    limit: int = Query(100, ge=1, le=1000),
    category: str | None = None,
    src_ip: str | None = None,
) -> list[LogEvent]:
    q = select(LogEvent)
    if category:
        q = q.where(LogEvent.category == category)
    if src_ip:
        q = q.where(LogEvent.src_ip == src_ip)
    return list((await session.scalars(q.order_by(LogEvent.timestamp.desc()).limit(limit))).all())


# --- Alertes (N1) -------------------------------------------------------------------------------------------


@router.get("/alerts", response_model=AlertPage)
async def list_alerts(
    session: SessionDep,
    _: SocL1,
    status: list[AlertStatus] = Query(default=[]),
    severity: list[str] = Query(default=[]),
    tier: int | None = Query(default=None, ge=1, le=3),
    rule: str | None = None,
    q: str | None = Query(default=None, max_length=200),
    open_only: bool = False,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
) -> AlertPage:
    base = select(Alert)
    if open_only:
        base = base.where(Alert.status.in_(soc.OPEN_ALERT))
    if status:
        base = base.where(Alert.status.in_(status))
    if severity:
        base = base.where(Alert.severity.in_([s.upper() for s in severity]))
    if tier:
        base = base.where(Alert.tier == tier)
    if rule:
        base = base.where(Alert.rule_slug == rule)
    if q:
        like = f"%{q.lower()}%"
        base = base.where(
            or_(func.lower(Alert.title).like(like), Alert.src_ip.like(like), func.lower(Alert.user).like(like))
        )
    total = await session.scalar(select(func.count()).select_from(base.subquery())) or 0
    items = (
        await session.scalars(base.order_by(Alert.last_seen.desc()).offset((page - 1) * page_size).limit(page_size))
    ).all()
    return AlertPage(items=[AlertOut.model_validate(a) for a in items], total=total)


async def _alert(session: SessionDep, alert_id: uuid.UUID) -> Alert:
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise AppError(404, "not_found")
    return alert


@router.get("/alerts/{alert_id}", response_model=AlertDetail)
async def alert_detail(
    alert_id: uuid.UUID, session: SessionDep, _: SocL1, language: str = Depends(lang)
) -> AlertDetail:
    alert = await _alert(session, alert_id)
    ids = [uuid.UUID(i) for i in alert.evidence.get("event_ids", [])[:100]]
    events = (
        (await session.scalars(select(LogEvent).where(LogEvent.id.in_(ids)).order_by(LogEvent.timestamp))).all()
        if ids
        else []
    )
    rule = await session.get(DetectionRule, alert.rule_id) if alert.rule_id else None
    playbook = render_playbook(rule.playbook if rule else "generic", language)
    return AlertDetail.model_validate(alert).model_copy(
        update={"events": [EventOut.model_validate(e) for e in events], "playbook": playbook}
    )


@router.post("/alerts/{alert_id}/status", response_model=AlertOut)
async def change_alert_status(
    alert_id: uuid.UUID, data: AlertStatusIn, request: Request, session: SessionDep, user: SocL1
) -> Alert:
    alert = await _alert(session, alert_id)
    if data.status == AlertStatus.escalated:
        raise AppError(422, "invalid_transition")  # passer par /escalate (création d'incident)
    if data.status == AlertStatus.new and user.effective_soc_level < 2:
        raise AppError(403, "soc_level_required", level=2)  # réouverture = N2
    if not soc.can_transition(alert, data.status):
        raise AppError(409, "invalid_transition")
    if data.status in (AlertStatus.false_positive, AlertStatus.benign) and len(data.reason.strip()) < 5:
        raise AppError(422, "justification_required")
    soc.apply_alert_status(alert, data.status, user.id, data.reason)
    await audit(session, request, "soc.alert.status", user.id, "alert", str(alert.id), {"to": data.status.value})
    await session.commit()
    return alert


@router.post("/alerts/{alert_id}/assign", response_model=AlertOut)
async def assign_alert(alert_id: uuid.UUID, session: SessionDep, user: SocL1) -> Alert:
    alert = await _alert(session, alert_id)
    alert.assigned_to = user.id
    if alert.status == AlertStatus.new:
        soc.apply_alert_status(alert, AlertStatus.in_progress, user.id)
    await session.commit()
    return alert


@router.post("/alerts/{alert_id}/escalate", response_model=IncidentOut)
async def escalate_alert(
    alert_id: uuid.UUID,
    data: EscalateIn,
    request: Request,
    session: SessionDep,
    user: SocL1,
    language: str = Depends(lang),
) -> Incident:
    """N1 -> N2 : l'alerte confirmée devient (ou rejoint) un incident."""
    alert = await _alert(session, alert_id)
    if not soc.can_transition(alert, AlertStatus.escalated):
        raise AppError(409, "invalid_transition")
    rule = await session.get(DetectionRule, alert.rule_id) if alert.rule_id else None
    if data.incident_id:
        incident = await session.get(Incident, data.incident_id)
        if incident is None:
            raise AppError(404, "not_found")
        alert.incident_id = incident.id
        soc.apply_alert_status(alert, AlertStatus.escalated, user.id, data.note)
        alert.tier = max(alert.tier, 2)
        await soc.add_timeline(session, incident.id, user.id, "alert_linked", f"{alert.rule_slug}: {alert.title}")
        if SEV_ORDER.get(alert.severity, 0) > SEV_ORDER.get(incident.severity, 0):
            incident.severity = alert.severity
    else:
        incident = await soc.create_incident(
            session,
            title=data.title or alert.title,
            severity=alert.severity,
            user_id=user.id,
            description=f"{alert.description}\n\n{data.note}".strip(),
            alerts=[alert],
            playbook=rule.playbook if rule else "generic",
            lang=language,
        )
    if data.note:
        await soc.add_timeline(session, incident.id, user.id, "escalation", data.note)
    await audit(session, request, "soc.alert.escalate", user.id, "alert", str(alert.id), {"incident": str(incident.id)})
    await session.commit()
    return incident


# --- Incidents (N2) ----------------------------------------------------------------------------------------


@router.get("/incidents", response_model=list[IncidentOut])
async def list_incidents(
    session: SessionDep,
    _: SocL2,
    status: list[IncidentStatus] = Query(default=[]),
    tier: int | None = Query(default=None, ge=2, le=3),
) -> list[Incident]:
    q = select(Incident)
    if status:
        q = q.where(Incident.status.in_(status))
    if tier:
        q = q.where(Incident.tier == tier)
    return list((await session.scalars(q.order_by(Incident.created_at.desc()).limit(500))).all())


@router.post("/incidents", response_model=IncidentOut, status_code=201)
async def declare_incident(
    data: IncidentCreate, request: Request, session: SessionDep, user: SocL2, language: str = Depends(lang)
) -> Incident:
    """Incident déclaré sans alerte préalable => compté comme faux négatif (détection manquée)."""
    incident = await soc.create_incident(
        session,
        title=data.title,
        severity=data.severity,
        user_id=user.id,
        description=data.description,
        playbook=data.playbook,
        detection_source="manual",
        lang=language,
    )
    incident.tlp = data.tlp
    await audit(session, request, "soc.incident.create", user.id, "incident", str(incident.id))
    await session.commit()
    return incident


async def _incident(session: SessionDep, incident_id: uuid.UUID) -> Incident:
    incident = await session.get(Incident, incident_id)
    if incident is None:
        raise AppError(404, "not_found")
    return incident


@router.get("/incidents/{incident_id}", response_model=IncidentDetail)
async def incident_detail(incident_id: uuid.UUID, session: SessionDep, _: SocL2) -> IncidentDetail:
    inc = await _incident(session, incident_id)
    tasks = (
        await session.scalars(
            select(IncidentTask).where(IncidentTask.incident_id == inc.id).order_by(IncidentTask.created_at)
        )
    ).all()
    obs = (await session.scalars(select(Observable).where(Observable.incident_id == inc.id))).all()
    timeline = (
        await session.scalars(
            select(IncidentEvent).where(IncidentEvent.incident_id == inc.id).order_by(IncidentEvent.created_at)
        )
    ).all()
    alerts = (await session.scalars(select(Alert).where(Alert.incident_id == inc.id))).all()
    return IncidentDetail.model_validate(inc).model_copy(
        update={
            "tasks": [TaskOut.model_validate(t) for t in tasks],
            "observables": [ObservableOut.model_validate(o) for o in obs],
            "timeline": [TimelineOut.model_validate(t) for t in timeline],
            "alerts": [AlertOut.model_validate(a) for a in alerts],
        }
    )


@router.patch("/incidents/{incident_id}", response_model=IncidentOut)
async def update_incident(
    incident_id: uuid.UUID, data: IncidentUpdate, request: Request, session: SessionDep, user: SocL2
) -> Incident:
    inc = await _incident(session, incident_id)
    if data.status is not None and data.status != inc.status:
        if data.status == IncidentStatus.closed and not (data.lessons_learned or inc.lessons_learned).strip():
            raise AppError(422, "justification_required")  # pas de clôture sans retour d'expérience
        await soc.set_incident_status(session, inc, data.status, user.id, data.lessons_learned)
    for key in ("severity", "tlp", "assigned_to", "lessons_learned"):
        value = getattr(data, key)
        if value is not None:
            setattr(inc, key, value)
    await audit(
        session,
        request,
        "soc.incident.update",
        user.id,
        "incident",
        str(inc.id),
        data.model_dump(mode="json", exclude_none=True),
    )
    await session.commit()
    return inc


@router.post("/incidents/{incident_id}/escalate", response_model=IncidentOut)
async def escalate_incident(incident_id: uuid.UUID, data: CommentIn, session: SessionDep, user: SocL2) -> Incident:
    """N2 -> N3 : analyse complexe / threat hunting."""
    inc = await _incident(session, incident_id)
    inc.tier = 3
    await soc.add_timeline(session, inc.id, user.id, "escalation", f"N3: {data.message}")
    await session.commit()
    return inc


@router.post("/incidents/{incident_id}/comments", response_model=TimelineOut, status_code=201)
async def comment_incident(incident_id: uuid.UUID, data: CommentIn, session: SessionDep, user: SocL2) -> IncidentEvent:
    inc = await _incident(session, incident_id)
    ev = IncidentEvent(incident_id=inc.id, user_id=user.id, kind="comment", message=data.message)
    session.add(ev)
    await session.commit()
    return ev


@router.post("/incidents/{incident_id}/observables", response_model=ObservableOut, status_code=201)
async def add_observable(incident_id: uuid.UUID, data: ObservableIn, session: SessionDep, user: SocL2) -> Observable:
    inc = await _incident(session, incident_id)
    obs = Observable(incident_id=inc.id, **data.model_dump())
    session.add(obs)
    await soc.add_timeline(session, inc.id, user.id, "observable", f"{data.type}: {data.value}")
    await session.commit()
    return obs


@router.patch("/incidents/{incident_id}/tasks/{task_id}", response_model=TaskOut)
async def toggle_task(incident_id: uuid.UUID, task_id: uuid.UUID, session: SessionDep, user: SocL2) -> IncidentTask:
    task = await session.get(IncidentTask, task_id)
    if task is None or task.incident_id != incident_id:
        raise AppError(404, "not_found")
    task.done = not task.done
    task.done_by = user.id if task.done else None
    task.done_at = utcnow() if task.done else None
    await soc.add_timeline(session, incident_id, user.id, "task_done" if task.done else "task_reopened", task.title)
    await session.commit()
    return task


# --- Règles & hunting (N3) ---------------------------------------------------------------------------------


@router.get("/rules", response_model=list[RuleOut])
async def list_rules(session: SessionDep, _: SocL1) -> list[DetectionRule]:
    return list(
        (await session.scalars(select(DetectionRule).order_by(DetectionRule.builtin.desc(), DetectionRule.slug))).all()
    )


def _validate_rule(kind: RuleKind, definition: dict[str, Any]) -> None:
    try:
        CompiledRule(kind.value, definition)
    except RuleError as exc:
        raise AppError(422, "invalid_rule", reason=str(exc)) from exc


@router.post("/rules", response_model=RuleOut, status_code=201)
async def create_rule(data: RuleIn, request: Request, session: SessionDep, user: SocL3) -> DetectionRule:
    _validate_rule(data.kind, data.definition)
    if await session.scalar(select(DetectionRule.id).where(DetectionRule.slug == data.slug)):
        raise AppError(409, "invalid_rule", reason="slug already exists")
    rule = DetectionRule(**data.model_dump(), created_by=user.id, builtin=False)
    session.add(rule)
    await audit(session, request, "soc.rule.create", user.id, "rule", data.slug)
    await session.commit()
    return rule


@router.patch("/rules/{rule_id}", response_model=RuleOut)
async def update_rule(
    rule_id: uuid.UUID, data: RuleUpdate, request: Request, session: SessionDep, user: SocL3
) -> DetectionRule:
    rule = await session.get(DetectionRule, rule_id)
    if rule is None:
        raise AppError(404, "not_found")
    if rule.builtin and (data.definition is not None or data.name is not None):
        raise AppError(403, "forbidden")  # une règle fournie se désactive ou se duplique, elle ne se modifie pas
    if data.definition is not None:
        _validate_rule(rule.kind, data.definition)
    for key, value in data.model_dump(exclude_none=True).items():
        setattr(rule, key, value)
    rule.updated_at = utcnow()
    await audit(
        session,
        request,
        "soc.rule.update",
        user.id,
        "rule",
        rule.slug,
        data.model_dump(mode="json", exclude_none=True, exclude={"definition"}),
    )
    await session.commit()
    return rule


@router.delete("/rules/{rule_id}", status_code=204, response_class=Response, response_model=None)
async def delete_rule(rule_id: uuid.UUID, request: Request, session: SessionDep, user: SocL3) -> None:
    rule = await session.get(DetectionRule, rule_id)
    if rule is None:
        raise AppError(404, "not_found")
    if rule.builtin:
        raise AppError(403, "forbidden")
    await session.delete(rule)
    await audit(session, request, "soc.rule.delete", user.id, "rule", rule.slug)
    await session.commit()


@router.post("/rules/test")
async def test_rule(data: RuleTestIn, session: SessionDep, _: SocL3) -> dict[str, Any]:
    """Rejoue une règle sur l'historique sans créer d'alerte (conception de cas d'usage)."""
    try:
        compiled = CompiledRule(data.kind.value, data.definition)
    except RuleError as exc:
        raise AppError(422, "invalid_rule", reason=str(exc)) from exc
    q = select(LogEvent).where(LogEvent.timestamp >= utcnow() - timedelta(hours=data.hours))
    if data.logsource != "*":
        q = q.where(LogEvent.category == data.logsource)
    events = (await session.scalars(q.order_by(LogEvent.timestamp).limit(soc.MAX_WINDOW_EVENTS))).all()
    hits = compiled.evaluate(events)
    return {
        "events_evaluated": len(events),
        "hits": len(hits),
        "samples": [
            {
                "key": h.key,
                "src_ip": h.src_ip,
                "host": h.host,
                "user": h.user,
                "evidence": h.evidence,
                "events": [EventOut.model_validate(events[i]).model_dump(mode="json") for i in h.events[:5]],
            }
            for h in hits[:20]
        ],
    }


@router.post("/hunt", response_model=list[EventOut])
async def hunt(data: HuntIn, session: SessionDep, _: SocL3) -> list[LogEvent]:
    q = select(LogEvent)
    for attr in ("src_ip", "user", "host", "category", "source", "outcome"):
        value = getattr(data, attr)
        if value:
            q = q.where(getattr(LogEvent, attr) == value)
    if data.start:
        q = q.where(LogEvent.timestamp >= data.start)
    if data.end:
        q = q.where(LogEvent.timestamp <= data.end)
    if data.text:
        q = q.where(func.lower(LogEvent.message).like(f"%{data.text.lower()}%"))
    rows = (
        await session.scalars(
            q.order_by(LogEvent.timestamp.desc()).limit(soc.MAX_WINDOW_EVENTS if data.selection else data.limit)
        )
    ).all()
    if data.selection:
        try:
            compiled = CompiledRule("match", {"selection": data.selection})
        except RuleError as exc:
            raise AppError(422, "invalid_rule", reason=str(exc)) from exc
        rows = [r for r in rows if compiled.matches(r)][: data.limit]
    return list(rows)


# --- Pilotage --------------------------------------------------------------------------------------------


@router.get("/metrics")
async def metrics(session: SessionDep, _: SocL1, days: int = Query(30, ge=1, le=365)) -> dict[str, Any]:
    return await soc.soc_metrics(session, days)


@router.get("/mitre")
async def mitre_coverage(session: SessionDep, _: SocL1) -> list[dict[str, Any]]:
    rules = (await session.scalars(select(DetectionRule).where(DetectionRule.enabled.is_(True)))).all()
    alerts = (await session.scalars(select(Alert.mitre_techniques))).all()
    counts: dict[str, int] = {}
    for techs in alerts:
        for t in techs or []:
            counts[t] = counts.get(t, 0) + 1
    return mitre.coverage([r.mitre_techniques for r in rules], counts)


@router.get("/playbooks")
async def playbooks(_: SocL1, language: str = Depends(lang)) -> list[dict[str, Any]]:
    return [render_playbook(name, language) for name in PLAYBOOKS]

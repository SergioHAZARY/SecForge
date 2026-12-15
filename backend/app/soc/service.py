"""Logique métier du SOC : ingestion, détection, alertes, triage N1/N2/N3, incidents, métriques."""

from __future__ import annotations

import logging
import uuid
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.base import utcnow
from app.models.finding import Category, Finding, Severity
from app.models.scan import Scan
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
    Phase,
    RuleKind,
)
from app.soc.builtin_rules import BUILTIN_RULES
from app.soc.parsers import ParsedEvent
from app.soc.playbooks import playbook_steps
from app.soc.rules import CompiledRule, RuleHit

log = logging.getLogger("secforge.soc")

OPEN_ALERT = (AlertStatus.new, AlertStatus.in_progress, AlertStatus.escalated)
LEVEL_TO_SEVERITY = {"low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL"}
MAX_WINDOW_EVENTS = 50_000


def as_aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


# --- Règles -------------------------------------------------------------------------------------------------


async def seed_builtin_rules(session: AsyncSession) -> int:
    existing = {r.slug: r for r in (await session.scalars(select(DetectionRule))).all()}
    created = 0
    for spec in BUILTIN_RULES:
        rule = existing.get(spec["slug"])
        if rule is None:
            session.add(
                DetectionRule(
                    builtin=True, kind=RuleKind(spec["kind"]), **{k: v for k, v in spec.items() if k != "kind"}
                )
            )
            created += 1
        elif rule.builtin and rule.definition != spec["definition"]:
            rule.definition = spec["definition"]  # mise à jour du contenu, l'état « enabled » est conservé
            rule.updated_at = utcnow()
    await session.commit()
    return created


async def load_rules(session: AsyncSession, kinds: set[RuleKind]) -> list[tuple[DetectionRule, CompiledRule]]:
    rules = (
        await session.scalars(
            select(DetectionRule).where(DetectionRule.enabled.is_(True), DetectionRule.kind.in_(kinds))
        )
    ).all()
    compiled = []
    for r in rules:
        try:
            compiled.append((r, CompiledRule(r.kind.value, r.definition)))
        except ValueError:
            log.warning("invalid rule skipped", extra={"event": "rule_invalid"})
    return compiled


# --- Alertes ------------------------------------------------------------------------------------------------


def _alert_title(rule: DetectionRule, hit: RuleHit) -> str:
    who = hit.src_ip or hit.host or hit.user or ""
    return f"{rule.name}{f' — {who}' if who else ''}"[:300]


async def upsert_alert(
    session: AsyncSession,
    rule: DetectionRule,
    hit: RuleHit,
    event_ids: list[str],
    dedup_key: str,
    project_id: uuid.UUID | None = None,
    scan_id: uuid.UUID | None = None,
    ts: datetime | None = None,
) -> tuple[Alert, bool]:
    now = utcnow()
    existing = await session.scalar(
        select(Alert)
        .where(Alert.dedup_key == dedup_key, Alert.status.in_(OPEN_ALERT))
        .order_by(Alert.created_at.desc())
        .limit(1)
    )
    if existing is not None:
        existing.occurrences += 1
        existing.last_seen = ts or now
        ids = list(dict.fromkeys([*existing.evidence.get("event_ids", []), *event_ids]))[:200]
        existing.evidence = {**existing.evidence, **hit.evidence, "event_ids": ids}
        return existing, False
    alert = Alert(
        rule_id=rule.id,
        rule_slug=rule.slug,
        title=_alert_title(rule, hit),
        description=rule.description,
        severity=LEVEL_TO_SEVERITY.get(rule.level, "MEDIUM"),
        mitre_tactic=rule.mitre_tactic,
        mitre_techniques=list(rule.mitre_techniques),
        src_ip=hit.src_ip,
        host=hit.host or None,
        user=hit.user,
        project_id=project_id,
        scan_id=scan_id,
        evidence={**hit.evidence, "event_ids": event_ids[:200]},
        dedup_key=dedup_key[:128],
        first_seen=ts or now,
        last_seen=ts or now,
        tier=3 if rule.level == "critical" and rule.kind == RuleKind.match and rule.logsource == "process" else 1,
    )
    session.add(alert)
    return alert, True


async def _apply_hits(
    session: AsyncSession, rule: DetectionRule, hits: list[RuleHit], events: Sequence[LogEvent]
) -> int:
    created = 0
    for hit in hits:
        ids = [str(events[i].id) for i in hit.events]
        key = (
            f"{rule.slug}:{hit.key}"
            if rule.kind != RuleKind.match
            else f"{rule.slug}:{hit.src_ip or hit.host or hit.user or 'na'}"
        )
        _, new = await upsert_alert(
            session,
            rule,
            hit,
            ids,
            key,
            project_id=events[hit.events[0]].project_id,
            ts=as_aware(events[hit.events[-1]].timestamp),
        )
        created += int(new)
    return created


def _to_model(ev: ParsedEvent, batch: uuid.UUID, project_id: uuid.UUID | None) -> LogEvent:
    return LogEvent(
        source=ev.source[:40],
        category=ev.category[:40],
        timestamp=ev.timestamp,
        host=ev.host[:255],
        src_ip=(ev.src_ip or None) and ev.src_ip[:64],
        user=(ev.user or None) and str(ev.user)[:255],
        action=ev.action[:64],
        outcome=ev.outcome[:16],
        message=ev.message,
        fields=ev.fields,
        project_id=project_id,
        batch_id=batch,
    )


async def evaluate_window_rules(
    session: AsyncSession, start: datetime, end: datetime, categories: set[str] | None = None
) -> int:
    created = 0
    for rule, compiled in await load_rules(session, {RuleKind.threshold, RuleKind.beaconing}):
        if categories is not None and rule.logsource not in categories and rule.logsource != "*":
            continue
        window = int(rule.definition.get("window_seconds", 3600))
        q = select(LogEvent).where(
            LogEvent.timestamp >= start - timedelta(seconds=window),
            LogEvent.timestamp <= end + timedelta(seconds=window),
        )
        if rule.logsource != "*":
            q = q.where(LogEvent.category == rule.logsource)
        events = (await session.scalars(q.order_by(LogEvent.timestamp).limit(MAX_WINDOW_EVENTS))).all()
        if events:
            created += await _apply_hits(session, rule, compiled.evaluate(events), events)
    return created


async def ingest_events(
    session: AsyncSession, parsed: list[ParsedEvent], project_id: uuid.UUID | None = None
) -> dict[str, Any]:
    """Stocke les événements, applique immédiatement les règles « match » puis les règles à fenêtre."""
    if not parsed:
        return {"batch_id": None, "stored": 0, "alerts_created": 0}
    batch = uuid.uuid4()
    models = [_to_model(e, batch, project_id) for e in parsed]
    session.add_all(models)
    await session.flush()
    created = 0
    for rule, compiled in await load_rules(session, {RuleKind.match}):
        candidates = [m for m in models if rule.logsource in ("*", m.category, m.source)]
        if candidates:
            created += await _apply_hits(session, rule, compiled.evaluate(candidates), candidates)
    stamps = [m.timestamp if m.timestamp.tzinfo else m.timestamp.replace(tzinfo=UTC) for m in models]
    created += await evaluate_window_rules(session, min(stamps), max(stamps), {m.category for m in models})
    await session.flush()
    return {"batch_id": str(batch), "stored": len(models), "alerts_created": created}


async def run_window_rules(session: AsyncSession, minutes: int = 15) -> int:
    """Tâche périodique (worker) : règles à fenêtre sur les événements récemment ingérés."""
    since = utcnow() - timedelta(minutes=minutes)
    row = (
        await session.execute(
            select(func.min(LogEvent.timestamp), func.max(LogEvent.timestamp)).where(LogEvent.created_at >= since)
        )
    ).one()
    if row[0] is None:
        return 0
    start, end = as_aware(row[0]), as_aware(row[1])
    assert start is not None and end is not None
    return await evaluate_window_rules(session, start, end)


async def alerts_from_scan(session: AsyncSession, scan: Scan) -> int:
    """Les findings critiques d'un scan deviennent des événements « secforge-scan » évalués par le SOC."""
    findings = (
        await session.scalars(
            select(Finding).where(
                Finding.scan_id == scan.id,
                (Finding.category == Category.secret)
                | (
                    Finding.category.in_([Category.dependency, Category.image])
                    & (Finding.severity == Severity.CRITICAL)
                ),
            )
        )
    ).all()
    if not findings:
        return 0
    batch = uuid.uuid4()
    events = [
        LogEvent(
            source="secforge-scan",
            category="secforge-scan",
            timestamp=utcnow(),
            host=scan.repo_url[:255],
            action="finding",
            outcome="success",
            message=f"{f.title} ({f.file_path or ''})"[:2000],
            project_id=scan.project_id,
            batch_id=batch,
            fields={
                "category": f.category.value,
                "severity": f.severity.value,
                "tool": f.tool,
                "rule_id": f.rule_id,
                "package": f.package,
                "file_path": f.file_path,
                "finding_id": str(f.id),
                "fingerprint": f.fingerprint,
            },
        )
        for f in findings
    ]
    session.add_all(events)
    await session.flush()
    created = 0
    for rule, compiled in await load_rules(session, {RuleKind.match}):
        if rule.logsource != "secforge-scan":
            continue
        idxs = [i for i, e in enumerate(events) if compiled.matches(e)]
        if not idxs:
            continue
        hit = RuleHit(
            key=str(scan.project_id),
            events=idxs,
            host=scan.repo_url,
            evidence={"findings": [events[i].fields for i in idxs][:50], "count": len(idxs), "commit": scan.commit_sha},
        )
        alert, new = await upsert_alert(
            session,
            rule,
            hit,
            [str(events[i].id) for i in idxs],
            f"{rule.slug}:{scan.project_id}",
            project_id=scan.project_id,
            scan_id=scan.id,
        )
        alert.title = f"{rule.name} — {scan.repo_url}"[:300]
        alert.scan_id = scan.id
        created += int(new)
    return created


# --- Triage & incidents ------------------------------------------------------------------------------------

VERDICTS = {AlertStatus.true_positive, AlertStatus.false_positive, AlertStatus.benign}


def can_transition(alert: Alert, to: AlertStatus) -> bool:
    current = alert.status
    if to == AlertStatus.in_progress:
        return current == AlertStatus.new
    if to in VERDICTS:
        return current in (AlertStatus.new, AlertStatus.in_progress)
    if to == AlertStatus.escalated:
        return current in (AlertStatus.new, AlertStatus.in_progress, AlertStatus.true_positive)
    if to == AlertStatus.new:  # réouverture
        return current in VERDICTS or current == AlertStatus.closed
    if to == AlertStatus.closed:
        return current != AlertStatus.closed
    return False


def apply_alert_status(alert: Alert, to: AlertStatus, user_id: uuid.UUID, reason: str = "") -> None:
    now = utcnow()
    if alert.acknowledged_at is None and to != AlertStatus.new:
        alert.acknowledged_at = now
    if to in VERDICTS or to == AlertStatus.closed:
        alert.resolved_at = now
        alert.triaged_by = user_id
        alert.verdict_reason = reason
    if to == AlertStatus.new:
        alert.resolved_at = None
        alert.acknowledged_at = None
    if alert.assigned_to is None:
        alert.assigned_to = user_id
    alert.status = to


async def add_timeline(
    session: AsyncSession, incident_id: uuid.UUID, user_id: uuid.UUID | None, kind: str, message: str
) -> None:
    session.add(IncidentEvent(incident_id=incident_id, user_id=user_id, kind=kind, message=message[:4000]))


def observables_from_alert(alert: Alert) -> list[tuple[str, str]]:
    obs: list[tuple[str, str]] = []
    if alert.src_ip:
        obs.append(("ip", alert.src_ip))
    if alert.user:
        obs.append(("user", alert.user))
    if alert.host:
        obs.append(("url" if alert.host.startswith("http") else "host", alert.host))
    for f in alert.evidence.get("findings", [])[:20]:
        if f.get("rule_id", "").startswith("CVE-"):
            obs.append(("cve", f["rule_id"]))
    return obs


async def create_incident(
    session: AsyncSession,
    *,
    title: str,
    severity: str,
    user_id: uuid.UUID,
    description: str = "",
    playbook: str = "generic",
    alerts: Sequence[Alert] = (),
    detection_source: str = "alert",
    lang: str = "fr",
) -> Incident:
    techniques = sorted({t for a in alerts for t in a.mitre_techniques})
    incident = Incident(
        title=title[:300],
        description=description,
        severity=severity,
        playbook=playbook,
        created_by=user_id,
        assigned_to=user_id,
        mitre_techniques=techniques,
        detection_source=detection_source,
    )
    session.add(incident)
    await session.flush()
    for phase, fr, en in playbook_steps(playbook):
        session.add(IncidentTask(incident_id=incident.id, phase=phase, title=fr if lang == "fr" else en))
    seen: set[tuple[str, str]] = set()
    for alert in alerts:
        alert.incident_id = incident.id
        if alert.status != AlertStatus.escalated:
            apply_alert_status(alert, AlertStatus.escalated, user_id, "escalated")
        alert.tier = max(alert.tier, 2)
        for typ, val in observables_from_alert(alert):
            if (typ, val) not in seen:
                seen.add((typ, val))
                session.add(Observable(incident_id=incident.id, type=typ, value=val[:1024], ioc=typ in ("ip", "cve")))
        await add_timeline(session, incident.id, user_id, "alert_linked", f"{alert.rule_slug}: {alert.title}")
    await add_timeline(session, incident.id, user_id, "created", f"Incident created ({detection_source})")
    return incident


PHASE_FOR_STATUS = {
    IncidentStatus.open: Phase.identification,
    IncidentStatus.contained: Phase.containment,
    IncidentStatus.eradicated: Phase.eradication,
    IncidentStatus.recovered: Phase.recovery,
    IncidentStatus.closed: Phase.lessons_learned,
}
STATUS_ORDER = list(IncidentStatus)


async def set_incident_status(
    session: AsyncSession, incident: Incident, to: IncidentStatus, user_id: uuid.UUID, lessons: str | None = None
) -> None:
    incident.status = to
    incident.phase = PHASE_FOR_STATUS[to]
    if to == IncidentStatus.closed:
        incident.closed_at = utcnow()
        if lessons:
            incident.lessons_learned = lessons
        alerts = (await session.scalars(select(Alert).where(Alert.incident_id == incident.id))).all()
        for a in alerts:
            if a.status == AlertStatus.escalated:
                a.status = AlertStatus.true_positive  # escaladée puis confirmée par l'incident
                a.resolved_at = utcnow()
    await add_timeline(session, incident.id, user_id, "status_change", f"{to.value}")


# --- Métriques & couverture ---------------------------------------------------------------------------------


def _avg_minutes(deltas: list[timedelta]) -> float | None:
    return round(sum(d.total_seconds() for d in deltas) / len(deltas) / 60, 1) if deltas else None


async def soc_metrics(session: AsyncSession, days: int = 30) -> dict[str, Any]:
    since = utcnow() - timedelta(days=days)
    alerts = (await session.scalars(select(Alert).where(Alert.created_at >= since))).all()
    incidents = (await session.scalars(select(Incident).where(Incident.created_at >= since))).all()
    status = Counter(a.status.value for a in alerts)
    tp = status["true_positive"] + status["escalated"]
    fp = status["false_positive"]
    benign = status["benign"]
    fn = sum(1 for i in incidents if i.detection_source == "manual")
    per_rule: dict[str, dict[str, int]] = {}
    for a in alerts:
        r = per_rule.setdefault(a.rule_slug, {"total": 0, "tp": 0, "fp": 0, "benign": 0, "open": 0})
        r["total"] += 1
        if a.status in (AlertStatus.true_positive, AlertStatus.escalated):
            r["tp"] += 1
        elif a.status == AlertStatus.false_positive:
            r["fp"] += 1
        elif a.status == AlertStatus.benign:
            r["benign"] += 1
        elif a.status in (AlertStatus.new, AlertStatus.in_progress):
            r["open"] += 1
    rules_quality = []
    for slug, r in per_rule.items():
        decided = r["tp"] + r["fp"]
        rules_quality.append(
            {
                "rule": slug,
                **r,
                "precision": round(r["tp"] / decided, 3) if decided else None,
                "fp_rate": round(r["fp"] / decided, 3) if decided else None,
                "needs_tuning": bool(decided >= 3 and r["fp"] / decided > 0.5),
            }
        )
    mtta = [as_aware(a.acknowledged_at) - as_aware(a.created_at) for a in alerts if a.acknowledged_at]  # type: ignore[operator]
    mttr = [as_aware(a.resolved_at) - as_aware(a.created_at) for a in alerts if a.resolved_at]  # type: ignore[operator]
    per_day = Counter(as_aware(a.created_at).date().isoformat() for a in alerts)  # type: ignore[union-attr]
    return {
        "period_days": days,
        "alerts_total": len(alerts),
        "by_status": dict(status),
        "by_severity": dict(Counter(a.severity for a in alerts)),
        "by_tier": dict(Counter(str(a.tier) for a in alerts if a.status in OPEN_ALERT)),
        "confusion": {
            "true_positive": tp,
            "false_positive": fp,
            "benign": benign,
            "false_negative": fn,
            "precision": round(tp / (tp + fp), 3) if tp + fp else None,
            "recall": round(tp / (tp + fn), 3) if tp + fn else None,
        },
        "mtta_minutes": _avg_minutes(mtta),
        "mttr_minutes": _avg_minutes(mttr),
        "rules": sorted(rules_quality, key=lambda r: -r["total"]),
        "alerts_per_day": dict(sorted(per_day.items())),
        "top_sources": Counter(a.src_ip for a in alerts if a.src_ip).most_common(10),
        "incidents_open": sum(1 for i in incidents if i.status != IncidentStatus.closed),
        "incidents_total": len(incidents),
    }

"""Modèles du module SOC : événements, règles de détection, alertes, incidents (façon TheHive)."""

from __future__ import annotations

import enum
import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import JSON, Date, Enum, ForeignKey, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, IdMixin, utcnow


class RuleKind(enum.StrEnum):
    match = "match"  # correspondance de champs (style Sigma)
    threshold = "threshold"  # N occurrences par clé dans une fenêtre (brute force, scan de ports)
    beaconing = "beaconing"  # périodicité régulière (C2)


class AlertStatus(enum.StrEnum):
    new = "new"
    in_progress = "in_progress"
    true_positive = "true_positive"
    false_positive = "false_positive"
    benign = "benign"
    escalated = "escalated"
    closed = "closed"


class IncidentStatus(enum.StrEnum):
    open = "open"
    contained = "contained"
    eradicated = "eradicated"
    recovered = "recovered"
    closed = "closed"


class Phase(enum.StrEnum):
    """Cycle NIST SP 800-61."""

    identification = "identification"
    containment = "containment"
    eradication = "eradication"
    recovery = "recovery"
    lessons_learned = "lessons_learned"


class DetectionRule(IdMixin, Base):
    __tablename__ = "detection_rules"

    slug: Mapped[str] = mapped_column(String(80), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    kind: Mapped[RuleKind] = mapped_column(Enum(RuleKind, native_enum=False, length=16))
    level: Mapped[str] = mapped_column(String(10))  # low/medium/high/critical
    logsource: Mapped[str] = mapped_column(String(40))  # catégorie d'événement ciblée ou "*"
    mitre_tactic: Mapped[str] = mapped_column(String(16), default="")
    mitre_techniques: Mapped[list[str]] = mapped_column(JSON, default=list)
    definition: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    playbook: Mapped[str] = mapped_column(String(60), default="generic")
    enabled: Mapped[bool] = mapped_column(default=True)
    builtin: Mapped[bool] = mapped_column(default=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)


class LogEvent(IdMixin, Base):
    __tablename__ = "log_events"
    __table_args__ = (Index("ix_log_events_cat_ts", "category", "timestamp"),)

    source: Mapped[str] = mapped_column(String(40))  # auth.log, apache, firewall, sysmon, secforge...
    category: Mapped[str] = mapped_column(String(40))  # authentication, web, network, process, registry...
    timestamp: Mapped[datetime] = mapped_column(index=True)
    host: Mapped[str] = mapped_column(String(255), default="")
    src_ip: Mapped[str | None] = mapped_column(String(64), default=None, index=True)
    user: Mapped[str | None] = mapped_column(String(255), default=None)
    action: Mapped[str] = mapped_column(String(64), default="")
    outcome: Mapped[str] = mapped_column(String(16), default="")  # success / failure / unknown
    message: Mapped[str] = mapped_column(Text, default="")
    fields: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    project_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("projects.id", ondelete="SET NULL"))
    batch_id: Mapped[uuid.UUID | None] = mapped_column(default=None, index=True)

    _TOP = frozenset({"source", "category", "host", "src_ip", "user", "action", "outcome", "message", "timestamp"})

    def get(self, path: str) -> Any:
        """Accès aux champs pour le moteur de règles (même contrat que soc.parsers.ParsedEvent)."""
        if path.startswith("fields."):
            return (self.fields or {}).get(path[7:])
        return getattr(self, path) if path in self._TOP else (self.fields or {}).get(path)


class Alert(IdMixin, Base):
    __tablename__ = "alerts"

    rule_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("detection_rules.id", ondelete="SET NULL"))
    rule_slug: Mapped[str] = mapped_column(String(80), default="")
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(10), index=True)
    status: Mapped[AlertStatus] = mapped_column(
        Enum(AlertStatus, native_enum=False, length=16), default=AlertStatus.new, index=True
    )
    tier: Mapped[int] = mapped_column(default=1)  # niveau SOC en charge
    mitre_tactic: Mapped[str] = mapped_column(String(16), default="")
    mitre_techniques: Mapped[list[str]] = mapped_column(JSON, default=list)
    src_ip: Mapped[str | None] = mapped_column(String(64), default=None)
    host: Mapped[str | None] = mapped_column(String(255), default=None)
    user: Mapped[str | None] = mapped_column(String(255), default=None)
    project_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("projects.id", ondelete="SET NULL"))
    scan_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("scans.id", ondelete="SET NULL"))
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    dedup_key: Mapped[str] = mapped_column(String(128), index=True)
    occurrences: Mapped[int] = mapped_column(default=1)
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)
    assigned_to: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    verdict_reason: Mapped[str] = mapped_column(Text, default="")
    triaged_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    acknowledged_at: Mapped[datetime | None] = mapped_column(default=None)
    resolved_at: Mapped[datetime | None] = mapped_column(default=None)
    incident_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("incidents.id", ondelete="SET NULL"))


class Incident(IdMixin, Base):
    __tablename__ = "incidents"

    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(10))
    status: Mapped[IncidentStatus] = mapped_column(
        Enum(IncidentStatus, native_enum=False, length=16), default=IncidentStatus.open, index=True
    )
    phase: Mapped[Phase] = mapped_column(Enum(Phase, native_enum=False, length=20), default=Phase.identification)
    tlp: Mapped[str] = mapped_column(String(12), default="AMBER")
    tier: Mapped[int] = mapped_column(default=2)
    # « alert » si l'incident provient d'une alerte, « manual » s'il a été déclaré sans détection
    # (compté comme faux négatif dans la matrice de confusion).
    detection_source: Mapped[str] = mapped_column(String(12), default="alert")
    playbook: Mapped[str] = mapped_column(String(60), default="generic")
    mitre_techniques: Mapped[list[str]] = mapped_column(JSON, default=list)
    assigned_to: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    lessons_learned: Mapped[str] = mapped_column(Text, default="")
    closed_at: Mapped[datetime | None] = mapped_column(default=None)


class IncidentTask(IdMixin, Base):
    __tablename__ = "incident_tasks"

    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    phase: Mapped[Phase] = mapped_column(Enum(Phase, native_enum=False, length=20))
    title: Mapped[str] = mapped_column(String(300))
    done: Mapped[bool] = mapped_column(default=False)
    done_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    done_at: Mapped[datetime | None] = mapped_column(default=None)


class Observable(IdMixin, Base):
    __tablename__ = "observables"

    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    type: Mapped[str] = mapped_column(String(16))  # ip, domain, url, hash, file, user, cve
    value: Mapped[str] = mapped_column(String(1024))
    ioc: Mapped[bool] = mapped_column(default=True)
    note: Mapped[str] = mapped_column(Text, default="")


class IncidentEvent(IdMixin, Base):
    """Chronologie de l'incident (commentaires, escalades, changements de phase)."""

    __tablename__ = "incident_events"

    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    kind: Mapped[str] = mapped_column(String(24))
    message: Mapped[str] = mapped_column(Text)


class KevEntry(Base):
    """Catalogue CISA KEV (vulnérabilités exploitées) importé pour la veille."""

    __tablename__ = "kev_entries"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    vendor: Mapped[str] = mapped_column(String(200), default="")
    product: Mapped[str] = mapped_column(String(200), default="")
    name: Mapped[str] = mapped_column(String(500), default="")
    date_added: Mapped[date | None] = mapped_column(Date, default=None)
    due_date: Mapped[date | None] = mapped_column(Date, default=None)
    known_ransomware: Mapped[bool] = mapped_column(default=False)
    imported_at: Mapped[datetime] = mapped_column(default=utcnow)

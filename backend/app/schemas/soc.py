from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.models.soc import AlertStatus, IncidentStatus, Phase, RuleKind


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    rule_slug: str
    title: str
    description: str
    severity: str
    status: AlertStatus
    tier: int
    mitre_tactic: str
    mitre_techniques: list[str]
    src_ip: str | None
    host: str | None
    user: str | None
    project_id: uuid.UUID | None
    scan_id: uuid.UUID | None
    evidence: dict[str, Any]
    occurrences: int
    first_seen: datetime
    last_seen: datetime
    created_at: datetime
    assigned_to: uuid.UUID | None
    verdict_reason: str
    acknowledged_at: datetime | None
    resolved_at: datetime | None
    incident_id: uuid.UUID | None


class AlertPage(BaseModel):
    items: list[AlertOut]
    total: int


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    source: str
    category: str
    timestamp: datetime
    host: str
    src_ip: str | None
    user: str | None
    action: str
    outcome: str
    message: str
    fields: dict[str, Any]


class AlertDetail(AlertOut):
    events: list[EventOut] = []
    playbook: dict[str, Any] = {}


class AlertStatusIn(BaseModel):
    status: AlertStatus
    reason: str = Field(default="", max_length=2000)


class EscalateIn(BaseModel):
    incident_id: uuid.UUID | None = None
    title: str | None = Field(default=None, max_length=300)
    note: str = Field(default="", max_length=2000)


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=300)
    description: str = Field(default="", max_length=10000)
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "MEDIUM"
    playbook: str = Field(default="generic", max_length=60)
    tlp: Literal["CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"] = "AMBER"


class IncidentUpdate(BaseModel):
    status: IncidentStatus | None = None
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] | None = None
    tlp: Literal["CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"] | None = None
    assigned_to: uuid.UUID | None = None
    lessons_learned: str | None = Field(default=None, max_length=20000)


class TaskOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    phase: Phase
    title: str
    done: bool
    done_at: datetime | None


class ObservableIn(BaseModel):
    type: Literal["ip", "domain", "url", "hash", "file", "user", "cve", "host", "email"]
    value: str = Field(min_length=1, max_length=1024)
    ioc: bool = True
    note: str = Field(default="", max_length=2000)


class ObservableOut(ObservableIn):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    created_at: datetime


class TimelineOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID | None
    kind: str
    message: str
    created_at: datetime


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    description: str
    severity: str
    status: IncidentStatus
    phase: Phase
    tlp: str
    tier: int
    detection_source: str
    playbook: str
    mitre_techniques: list[str]
    assigned_to: uuid.UUID | None
    created_by: uuid.UUID | None
    lessons_learned: str
    created_at: datetime
    closed_at: datetime | None


class IncidentDetail(IncidentOut):
    tasks: list[TaskOut] = []
    observables: list[ObservableOut] = []
    timeline: list[TimelineOut] = []
    alerts: list[AlertOut] = []


class CommentIn(BaseModel):
    message: str = Field(min_length=1, max_length=4000)


class RuleIn(BaseModel):
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,79}$")
    name: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=4000)
    kind: RuleKind
    level: Literal["low", "medium", "high", "critical"]
    logsource: str = Field(pattern=r"^(\*|[a-z0-9._-]{2,40})$")
    mitre_tactic: str = Field(default="", pattern=r"^(TA\d{4})?$")
    mitre_techniques: list[str] = Field(default_factory=list, max_length=10)
    playbook: str = Field(default="generic", max_length=60)
    definition: dict[str, Any]
    enabled: bool = True


class RuleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    level: Literal["low", "medium", "high", "critical"] | None = None
    definition: dict[str, Any] | None = None
    enabled: bool | None = None


class RuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    slug: str
    name: str
    description: str
    kind: RuleKind
    level: str
    logsource: str
    mitre_tactic: str
    mitre_techniques: list[str]
    definition: dict[str, Any]
    playbook: str
    enabled: bool
    builtin: bool
    updated_at: datetime


class RuleTestIn(BaseModel):
    kind: RuleKind
    definition: dict[str, Any]
    logsource: str = "*"
    hours: int = Field(default=24, ge=1, le=24 * 400)


class IngestIn(BaseModel):
    content: str = Field(min_length=1, max_length=10_000_000)
    format: Literal["auto", "auth", "syslog", "apache", "nginx", "firewall", "json", "sysmon"] = "auto"
    host: str = Field(default="", max_length=255)
    project_id: uuid.UUID | None = None


class EventIn(BaseModel):
    timestamp: datetime | None = None
    source: str = Field(default="api", max_length=40)
    category: str = Field(max_length=40)
    host: str = Field(default="", max_length=255)
    src_ip: str | None = Field(default=None, max_length=64)
    user: str | None = Field(default=None, max_length=255)
    action: str = Field(default="", max_length=64)
    outcome: Literal["success", "failure", "unknown"] = "unknown"
    message: str = Field(default="", max_length=4000)
    fields: dict[str, Any] = Field(default_factory=dict)


class HuntIn(BaseModel):
    text: str | None = Field(default=None, max_length=200)
    src_ip: str | None = Field(default=None, max_length=64)
    user: str | None = Field(default=None, max_length=255)
    host: str | None = Field(default=None, max_length=255)
    category: str | None = Field(default=None, max_length=40)
    source: str | None = Field(default=None, max_length=40)
    outcome: str | None = Field(default=None, max_length=16)
    start: datetime | None = None
    end: datetime | None = None
    selection: dict[str, Any] | None = None  # filtre avancé au format des règles (modificateurs Sigma)
    limit: int = Field(default=200, ge=1, le=2000)

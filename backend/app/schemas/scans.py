from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.models.finding import Category, FindingStatus, Severity
from app.models.scan import Gate, ScanStatus, ToolStatus


class ScanCreate(BaseModel):
    repo_url: str = Field(min_length=8, max_length=512)
    ref: str | None = Field(default=None, max_length=200)


class ToolRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    tool: str
    category: str
    image: str
    status: ToolStatus
    started_at: datetime | None
    finished_at: datetime | None
    duration_ms: int | None
    findings_count: int
    error: str | None


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    repo_url: str
    ref: str | None
    commit_sha: str | None
    status: ScanStatus
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None
    risk_score: int | None
    risk_grade: str | None
    gate: Gate | None
    severity_counts: dict[str, int]
    category_counts: dict[str, int]
    owasp_counts: dict[str, int]
    trend: dict[str, Any]
    ecosystems: list[str]
    previous_scan_id: uuid.UUID | None


class ScanDetail(ScanOut):
    tool_runs: list[ToolRunOut] = []


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    repo_url: str
    owner_id: uuid.UUID
    created_at: datetime
    last_scan: ScanOut | None = None
    scans_count: int = 0


class TrendPoint(BaseModel):
    scan_id: uuid.UUID
    created_at: datetime
    risk_score: int | None
    gate: Gate | None
    severity_counts: dict[str, int]
    new: int = 0
    resolved: int = 0


class ProjectDetail(ProjectOut):
    scans: list[ScanOut] = []
    history: list[TrendPoint] = []


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_id: uuid.UUID
    project_id: uuid.UUID
    tool: str
    tools: list[str]
    category: Category
    severity: Severity
    rule_id: str
    title: str
    description: str
    remediation: str
    file_path: str | None
    line: int | None
    cwe: str | None
    owasp_top10_2021: str | None
    package: str | None
    installed_version: str | None
    fixed_version: str | None
    references: list[str]
    fingerprint: str
    first_seen: datetime
    last_seen: datetime
    status: FindingStatus
    raw_ref: str | None
    fix_kind: str | None = None


class FindingPage(BaseModel):
    items: list[FindingOut]
    total: int
    page: int
    page_size: int
    facets: dict[str, dict[str, int]]


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID | None
    from_status: str
    to_status: str
    justification: str
    created_at: datetime


class FindingDetail(FindingOut):
    audit: list[AuditOut] = []
    raw: Any = None
    kev: bool = False
    expires_at: datetime | None = None


class TriageIn(BaseModel):
    status: FindingStatus
    justification: str = Field(default="", max_length=2000)
    expires_at: datetime | None = None


class RemediationCreate(BaseModel):
    # Vide : tous les findings corrigeables (ouverts ou triés) de l'analyse.
    finding_ids: list[uuid.UUID] | None = Field(default=None, max_length=500)


class RemediationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_id: uuid.UUID
    status: str
    items: list[dict[str, Any]]
    branch: str | None
    pr_url: str | None
    summary: dict[str, Any]
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None

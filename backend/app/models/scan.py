from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Enum, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, IdMixin


class ScanStatus(enum.StrEnum):
    queued = "queued"
    running = "running"
    completed = "completed"
    failed = "failed"


class Gate(enum.StrEnum):
    """Security gates du pipeline (cf. schéma « Pipeline DevSecOps »)."""

    passed = "passed"
    warning = "warning"
    failed = "failed"
    blocked = "blocked"
    exception = "exception"


class ToolStatus(enum.StrEnum):
    pending = "pending"
    running = "running"
    success = "success"
    failed = "failed"
    skipped = "skipped"


class Scan(IdMixin, Base):
    __tablename__ = "scans"

    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    requested_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    repo_url: Mapped[str] = mapped_column(String(512))
    ref: Mapped[str | None] = mapped_column(String(255), default=None)
    commit_sha: Mapped[str | None] = mapped_column(String(64), default=None)
    status: Mapped[ScanStatus] = mapped_column(
        Enum(ScanStatus, native_enum=False, length=16), default=ScanStatus.queued, index=True
    )
    started_at: Mapped[datetime | None] = mapped_column(default=None)
    finished_at: Mapped[datetime | None] = mapped_column(default=None)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    risk_score: Mapped[int | None] = mapped_column(Integer, default=None)
    risk_grade: Mapped[str | None] = mapped_column(String(2), default=None)
    gate: Mapped[Gate | None] = mapped_column(Enum(Gate, native_enum=False, length=16), default=None)
    severity_counts: Mapped[dict[str, int]] = mapped_column(JSON, default=dict)
    category_counts: Mapped[dict[str, int]] = mapped_column(JSON, default=dict)
    owasp_counts: Mapped[dict[str, int]] = mapped_column(JSON, default=dict)
    trend: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    ecosystems: Mapped[list[str]] = mapped_column(JSON, default=list)
    previous_scan_id: Mapped[uuid.UUID | None] = mapped_column(default=None)


class ScanToolRun(IdMixin, Base):
    __tablename__ = "scan_tool_runs"

    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    tool: Mapped[str] = mapped_column(String(40))
    category: Mapped[str] = mapped_column(String(20))
    image: Mapped[str] = mapped_column(String(200), default="")
    status: Mapped[ToolStatus] = mapped_column(
        Enum(ToolStatus, native_enum=False, length=16), default=ToolStatus.pending
    )
    started_at: Mapped[datetime | None] = mapped_column(default=None)
    finished_at: Mapped[datetime | None] = mapped_column(default=None)
    duration_ms: Mapped[int | None] = mapped_column(default=None)
    findings_count: Mapped[int] = mapped_column(default=0)
    error: Mapped[str | None] = mapped_column(Text, default=None)


class ScanArtifact(IdMixin, Base):
    """Sorties brutes des outils et SBOM CycloneDX (référencés par Finding.raw_ref)."""

    __tablename__ = "scan_artifacts"

    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(40))  # sbom_cyclonedx | raw:<tool>
    content: Mapped[Any] = mapped_column(JSON)
    size_bytes: Mapped[int] = mapped_column(default=0)

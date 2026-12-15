from __future__ import annotations

import enum
import uuid
from datetime import datetime

from sqlalchemy import JSON, Enum, ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, IdMixin, utcnow


class Severity(enum.StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_ORDER = {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1, Severity.INFO: 0}


class Category(enum.StrEnum):
    sast = "sast"
    secret = "secret"  # noqa: S105 (nom de catégorie)
    dependency = "dependency"
    iac = "iac"
    image = "image"


class FindingStatus(enum.StrEnum):
    open = "open"
    triaged = "triaged"
    false_positive = "false_positive"
    accepted = "accepted"  # risque accepté (exception documentée avec échéance)
    fixed = "fixed"


class Finding(IdMixin, Base):
    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_project_fp", "project_id", "fingerprint"),
        Index("ix_findings_scan_sev", "scan_id", "severity"),
    )

    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    tool: Mapped[str] = mapped_column(String(40))
    tools: Mapped[list[str]] = mapped_column(JSON, default=list)
    category: Mapped[Category] = mapped_column(Enum(Category, native_enum=False, length=16))
    severity: Mapped[Severity] = mapped_column(Enum(Severity, native_enum=False, length=10))
    rule_id: Mapped[str] = mapped_column(String(255), default="")
    title: Mapped[str] = mapped_column(String(500))
    description: Mapped[str] = mapped_column(Text, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    file_path: Mapped[str | None] = mapped_column(String(1024), default=None)
    line: Mapped[int | None] = mapped_column(default=None)
    cwe: Mapped[str | None] = mapped_column(String(32), default=None)
    owasp_top10_2021: Mapped[str | None] = mapped_column(String(64), default=None)
    package: Mapped[str | None] = mapped_column(String(255), default=None)
    installed_version: Mapped[str | None] = mapped_column(String(128), default=None)
    fixed_version: Mapped[str | None] = mapped_column(String(255), default=None)
    references: Mapped[list[str]] = mapped_column(JSON, default=list)
    fingerprint: Mapped[str] = mapped_column(String(64))
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)
    status: Mapped[FindingStatus] = mapped_column(
        Enum(FindingStatus, native_enum=False, length=16), default=FindingStatus.open
    )
    raw_ref: Mapped[str | None] = mapped_column(String(120), default=None)

    @property
    def fix_kind(self) -> str | None:
        """Type de correction automatique possible pour ce finding (None : remédiation manuelle)."""
        from app.remediation.planner import fix_kind

        kind = fix_kind(self)
        return kind.value if kind else None


class TriageDecision(IdMixin, Base):
    """Décision de triage persistante par (projet, fingerprint) : héritée par les scans suivants."""

    __tablename__ = "triage_decisions"
    __table_args__ = (UniqueConstraint("project_id", "fingerprint", name="uq_triage_project_fp"),)

    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    fingerprint: Mapped[str] = mapped_column(String(64))
    status: Mapped[FindingStatus] = mapped_column(Enum(FindingStatus, native_enum=False, length=16))
    justification: Mapped[str] = mapped_column(Text, default="")
    expires_at: Mapped[datetime | None] = mapped_column(default=None)
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


class FindingAudit(IdMixin, Base):
    """Piste d'audit immuable de chaque changement de statut."""

    __tablename__ = "finding_audit"

    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    fingerprint: Mapped[str] = mapped_column(String(64), index=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    from_status: Mapped[str] = mapped_column(String(16))
    to_status: Mapped[str] = mapped_column(String(16))
    justification: Mapped[str] = mapped_column(Text, default="")

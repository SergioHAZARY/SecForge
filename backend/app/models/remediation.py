"""Corrections automatiques : une demande = une branche + une Pull Request sur le dépôt analysé."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Enum, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, IdMixin


class RemediationStatus(enum.StrEnum):
    queued = "queued"
    running = "running"
    completed = "completed"  # Pull Request ouverte
    no_changes = "no_changes"  # rien à modifier (déjà corrigé, ou correctif non applicable)
    failed = "failed"


class Remediation(IdMixin, Base):
    __tablename__ = "remediations"

    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    status: Mapped[RemediationStatus] = mapped_column(
        Enum(RemediationStatus, native_enum=False, length=16), default=RemediationStatus.queued, index=True
    )
    # [{finding_id, kind, file_path, line, package, installed_version, fixed_version, rule_id, title}]
    items: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    branch: Mapped[str | None] = mapped_column(String(120), default=None)
    pr_url: Mapped[str | None] = mapped_column(String(300), default=None)
    # {"applied": [{finding_id, kind, detail}], "skipped": [{finding_id, kind, reason}]}
    summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    started_at: Mapped[datetime | None] = mapped_column(default=None)
    finished_at: Mapped[datetime | None] = mapped_column(default=None)

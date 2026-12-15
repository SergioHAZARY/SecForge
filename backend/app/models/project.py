from __future__ import annotations

import uuid

from sqlalchemy import ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, IdMixin


class Project(IdMixin, Base):
    """Un projet = un dépôt Git (URL normalisée) appartenant à un utilisateur."""

    __tablename__ = "projects"
    __table_args__ = (UniqueConstraint("owner_id", "repo_url", name="uq_projects_owner_repo"),)

    owner_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    repo_url: Mapped[str] = mapped_column(String(512))

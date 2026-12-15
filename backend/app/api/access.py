"""Contrôle d'accès aux ressources (un utilisateur ne voit que ses projets ; l'admin voit tout)."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import Select, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import AppError
from app.models.finding import Finding
from app.models.project import Project
from app.models.scan import Scan
from app.models.user import Role, User


def visible_projects(user: User) -> Select[Any]:
    q = select(Project.id)
    return q if user.role == Role.admin else q.where(Project.owner_id == user.id)


async def get_project(session: AsyncSession, user: User, project_id: uuid.UUID) -> Project:
    project = await session.get(Project, project_id)
    if project is None or (user.role != Role.admin and project.owner_id != user.id):
        raise AppError(404, "not_found")  # 404 plutôt que 403 : on ne révèle pas l'existence (anti-IDOR)
    return project


async def get_scan(session: AsyncSession, user: User, scan_id: uuid.UUID) -> Scan:
    scan = await session.get(Scan, scan_id)
    if scan is None:
        raise AppError(404, "not_found")
    await get_project(session, user, scan.project_id)
    return scan


async def get_finding(session: AsyncSession, user: User, finding_id: uuid.UUID) -> Finding:
    finding = await session.get(Finding, finding_id)
    if finding is None:
        raise AppError(404, "not_found")
    await get_project(session, user, finding.project_id)
    return finding

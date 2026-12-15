"""Écriture du journal d'audit + émission d'événements vers le SOC (SecForge se surveille lui-même)."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.ratelimit import client_ip
from app.db.base import utcnow
from app.models.audit import AuditLog
from app.models.soc import LogEvent


async def audit(
    session: AsyncSession,
    request: Request | None,
    action: str,
    user_id: uuid.UUID | None = None,
    target_type: str = "",
    target_id: str = "",
    details: dict[str, Any] | None = None,
) -> None:
    ip = client_ip(request) if request else ""
    session.add(
        AuditLog(
            user_id=user_id, action=action, target_type=target_type, target_id=target_id, ip=ip, details=details or {}
        )
    )


async def emit_auth_event(
    session: AsyncSession, request: Request, email: str, outcome: str, action: str = "login"
) -> None:
    """Chaque tentative d'authentification devient un LogEvent : la règle brute-force s'applique à SecForge."""
    session.add(
        LogEvent(
            source="secforge",
            category="authentication",
            timestamp=utcnow(),
            host="secforge-api",
            src_ip=client_ip(request),
            user=email[:255],
            action=action,
            outcome=outcome,
            message=f"SecForge {action} {outcome} for {email}",
            fields={"user_agent": request.headers.get("user-agent", "")[:255]},
        )
    )

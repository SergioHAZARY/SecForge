"""Dépendances communes : session, utilisateur courant, contrôle de rôle et de niveau SOC."""

from __future__ import annotations

import uuid
from typing import Annotated

import jwt
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import AppError
from app.core.i18n import pick_lang
from app.core.security import decode_token
from app.db.session import get_session
from app.models.user import Role, User

bearer = HTTPBearer(auto_error=False)

SessionDep = Annotated[AsyncSession, Depends(get_session)]


async def get_current_user(
    session: SessionDep,
    creds: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> User:
    if creds is None or creds.scheme.lower() != "bearer":
        raise AppError(401, "not_authenticated", headers={"WWW-Authenticate": "Bearer"})
    try:
        claims = decode_token(creds.credentials, "access")
        user_id = uuid.UUID(claims["sub"])
    except (jwt.PyJWTError, ValueError, KeyError) as exc:
        raise AppError(401, "invalid_token", headers={"WWW-Authenticate": "Bearer"}) from exc
    user = await session.get(User, user_id)
    if user is None or not user.is_active:
        raise AppError(401, "invalid_token", headers={"WWW-Authenticate": "Bearer"})
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


async def require_admin(user: CurrentUser) -> User:
    if user.role != Role.admin:
        raise AppError(403, "forbidden")
    return user


AdminUser = Annotated[User, Depends(require_admin)]


def require_soc(level: int):  # type: ignore[no-untyped-def]
    """N1 : tri des alertes ; N2 : incidents ; N3 : règles & threat hunting."""

    async def _dep(user: CurrentUser) -> User:
        if user.effective_soc_level < level:
            raise AppError(403, "soc_level_required", level=level)
        return user

    return _dep


SocL1 = Annotated[User, Depends(require_soc(1))]
SocL2 = Annotated[User, Depends(require_soc(2))]
SocL3 = Annotated[User, Depends(require_soc(3))]


def lang(request: Request) -> str:
    return pick_lang(request.headers.get("accept-language"))

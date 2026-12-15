"""Administration des utilisateurs (rôle admin requis)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Request
from sqlalchemy import select

from app.api.audit import audit
from app.api.deps import AdminUser, SessionDep
from app.core.errors import AppError
from app.models.user import User
from app.schemas.auth import UserAdminUpdate, UserOut

router = APIRouter(prefix="/users", tags=["users"])


@router.get("", response_model=list[UserOut])
async def list_users(session: SessionDep, _: AdminUser) -> list[User]:
    return list((await session.scalars(select(User).order_by(User.created_at))).all())


@router.patch("/{user_id}", response_model=UserOut)
async def update_user(
    user_id: uuid.UUID, data: UserAdminUpdate, request: Request, session: SessionDep, admin: AdminUser
) -> User:
    user = await session.get(User, user_id)
    if user is None:
        raise AppError(404, "not_found")
    if user.id == admin.id and (data.role is not None or data.is_active is False):
        raise AppError(403, "forbidden")  # un admin ne peut pas se rétrograder ni se désactiver lui-même
    changes = data.model_dump(exclude_none=True)
    for key, value in changes.items():
        setattr(user, key, value)
    await audit(
        session, request, "user.update", admin.id, "user", str(user.id), {k: str(v) for k, v in changes.items()}
    )
    await session.commit()
    return user

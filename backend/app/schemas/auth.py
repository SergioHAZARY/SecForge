from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.models.user import Role


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)
    full_name: str = Field(default="", max_length=120)
    locale: str = Field(default="fr", pattern="^(fr|en)$")


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class RefreshIn(BaseModel):
    refresh_token: str = Field(min_length=20, max_length=2048)


class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in: int


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    full_name: str
    role: Role
    soc_level: int
    is_active: bool
    locale: str
    created_at: datetime
    last_login_at: datetime | None


class UserUpdateSelf(BaseModel):
    full_name: str | None = Field(default=None, max_length=120)
    locale: str | None = Field(default=None, pattern="^(fr|en)$")


class PasswordChangeIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


class UserAdminUpdate(BaseModel):
    role: Role | None = None
    soc_level: int | None = Field(default=None, ge=0, le=3)
    is_active: bool | None = None
    full_name: str | None = Field(default=None, max_length=120)

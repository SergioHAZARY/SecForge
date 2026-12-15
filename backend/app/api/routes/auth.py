"""Inscription, connexion, rotation des refresh tokens, déconnexion."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import jwt
from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import select, update

from app.api.audit import audit, emit_auth_event
from app.api.deps import CurrentUser, SessionDep
from app.core.config import get_settings
from app.core.errors import AppError
from app.core.ratelimit import RateLimit, client_ip
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    needs_rehash,
    password_policy_errors,
    sha256_hex,
    verify_password,
)
from app.db.base import utcnow
from app.models.user import RefreshToken, Role, User
from app.schemas.auth import (
    LoginIn,
    PasswordChangeIn,
    RefreshIn,
    RegisterIn,
    TokenPair,
    UserOut,
    UserUpdateSelf,
)

router = APIRouter(prefix="/auth", tags=["auth"])


async def _issue_tokens(
    session: SessionDep, request: Request, user: User, family: uuid.UUID | None = None
) -> TokenPair:
    s = get_settings()
    fam = family or uuid.uuid4()
    refresh, jti, exp = create_refresh_token(user.id, fam)
    session.add(
        RefreshToken(
            user_id=user.id,
            jti_hash=sha256_hex(jti),
            family_id=fam,
            expires_at=exp,
            user_agent=request.headers.get("user-agent", "")[:255],
            ip=client_ip(request),
        )
    )
    return TokenPair(
        access_token=create_access_token(user.id, user.role.value, user.effective_soc_level),
        refresh_token=refresh,
        expires_in=s.access_token_ttl_minutes * 60,
    )


@router.post(
    "/register",
    response_model=UserOut,
    status_code=201,
    dependencies=[Depends(RateLimit("register", get_settings().rate_limit_register))],
)
async def register(data: RegisterIn, request: Request, session: SessionDep) -> User:
    s = get_settings()
    if not s.allow_registration:
        raise AppError(403, "registration_closed")
    email = data.email.lower()
    # Instance personnelle : inscription réservée aux adresses listées (comparaison insensible à la casse).
    if s.registration_allowed_emails and email not in {e.lower() for e in s.registration_allowed_emails}:
        raise AppError(403, "registration_closed")
    errors = password_policy_errors(data.password, email)
    if errors:
        raise AppError(422, errors[0])
    if await session.scalar(select(User.id).where(User.email == email)):
        raise AppError(409, "email_taken")
    # Le tout premier compte devient administrateur (installation auto-hébergée).
    is_first = (await session.scalar(select(User.id).limit(1))) is None
    user = User(
        email=email,
        password_hash=hash_password(data.password),
        full_name=data.full_name,
        locale=data.locale,
        role=Role.admin if is_first else Role.user,
        soc_level=3 if is_first else 0,
    )
    session.add(user)
    await session.flush()
    await audit(session, request, "user.register", user.id, "user", str(user.id))
    await session.commit()
    return user


@router.post(
    "/login", response_model=TokenPair, dependencies=[Depends(RateLimit("login", get_settings().rate_limit_login))]
)
async def login(data: LoginIn, request: Request, session: SessionDep) -> TokenPair:
    email = data.email.lower()
    user = await session.scalar(select(User).where(User.email == email))
    # verify_password est appelé même si l'utilisateur n'existe pas (temps constant, pas d'énumération).
    ok = verify_password(data.password, user.password_hash if user else None)
    if not ok or user is None:
        await emit_auth_event(session, request, email, "failure")
        await audit(session, request, "auth.login_failed", user.id if user else None, details={"email": email})
        await session.commit()
        raise AppError(401, "invalid_credentials")
    if not user.is_active:
        await emit_auth_event(session, request, email, "failure")
        await session.commit()
        raise AppError(403, "account_disabled")
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(data.password)
    user.last_login_at = utcnow()
    tokens = await _issue_tokens(session, request, user)
    await emit_auth_event(session, request, email, "success")
    await audit(session, request, "auth.login", user.id)
    await session.commit()
    return tokens


@router.post("/refresh", response_model=TokenPair, dependencies=[Depends(RateLimit("refresh", "60/minute"))])
async def refresh(data: RefreshIn, request: Request, session: SessionDep) -> TokenPair:
    try:
        claims = decode_token(data.refresh_token, "refresh")
        user_id, family = uuid.UUID(claims["sub"]), uuid.UUID(claims["fam"])
    except (jwt.PyJWTError, ValueError, KeyError) as exc:
        raise AppError(401, "invalid_token") from exc
    stored = await session.scalar(select(RefreshToken).where(RefreshToken.jti_hash == sha256_hex(claims["jti"])))
    if stored is None:
        raise AppError(401, "invalid_token")
    if stored.revoked_at is not None:
        # Réutilisation d'un jeton déjà tourné => vol probable : on révoque toute la famille.
        await session.execute(
            update(RefreshToken)
            .where(RefreshToken.family_id == family, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=utcnow())
        )
        await audit(session, request, "auth.refresh_reuse_detected", user_id, details={"family": str(family)})
        await session.commit()
        raise AppError(401, "invalid_token")
    expires = stored.expires_at if stored.expires_at.tzinfo else stored.expires_at.replace(tzinfo=UTC)
    if expires < datetime.now(UTC):
        raise AppError(401, "invalid_token")
    user = await session.get(User, user_id)
    if user is None or not user.is_active:
        raise AppError(401, "invalid_token")
    stored.revoked_at = utcnow()
    tokens = await _issue_tokens(session, request, user, family)
    await session.commit()
    return tokens


@router.post("/logout", status_code=204, response_class=Response, response_model=None)
async def logout(data: RefreshIn, request: Request, session: SessionDep, user: CurrentUser) -> None:
    try:
        claims = decode_token(data.refresh_token, "refresh")
    except jwt.PyJWTError:
        return None
    if claims.get("sub") == str(user.id):
        await session.execute(
            update(RefreshToken).where(RefreshToken.family_id == uuid.UUID(claims["fam"])).values(revoked_at=utcnow())
        )
        await audit(session, request, "auth.logout", user.id)
        await session.commit()
    return None


@router.get("/me", response_model=UserOut)
async def me(user: CurrentUser) -> User:
    return user


@router.patch("/me", response_model=UserOut)
async def update_me(data: UserUpdateSelf, session: SessionDep, user: CurrentUser) -> User:
    if data.full_name is not None:
        user.full_name = data.full_name
    if data.locale is not None:
        user.locale = data.locale
    await session.commit()
    return user


@router.post("/me/password", status_code=204, response_class=Response, response_model=None)
async def change_password(data: PasswordChangeIn, request: Request, session: SessionDep, user: CurrentUser) -> None:
    if not verify_password(data.current_password, user.password_hash):
        raise AppError(401, "invalid_credentials")
    errors = password_policy_errors(data.new_password, user.email)
    if errors:
        raise AppError(422, errors[0])
    user.password_hash = hash_password(data.new_password)
    # Changement de mot de passe => révocation de toutes les sessions.
    await session.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=utcnow())
    )
    await audit(session, request, "auth.password_changed", user.id)
    await session.commit()

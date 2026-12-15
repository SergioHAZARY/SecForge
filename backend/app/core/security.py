"""Hachage Argon2id et jetons JWT (access + refresh avec rotation)."""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from argon2.low_level import Type

from app.core.config import get_settings

# Paramètres OWASP 2024 pour Argon2id (m=19 MiB, t=2, p=1) relevés pour un serveur.
_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16, type=Type.ID)

# Hachage factice pour égaliser le temps de réponse quand l'utilisateur n'existe pas.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))

COMMON_PASSWORDS = {
    "password1234",
    "motdepasse123",
    "azertyuiop12",
    "qwertyuiop12",
    "123456789012",
    "administrator",
    "secforge1234",
    "changeme1234",
    "welcome12345",
    "letmein12345",
}


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


def password_policy_errors(password: str, email: str | None = None) -> list[str]:
    s = get_settings()
    errors: list[str] = []
    if len(password) < s.password_min_length:
        errors.append("password_too_short")
    if password.lower() in COMMON_PASSWORDS:
        errors.append("password_too_common")
    classes = sum(
        [
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        ]
    )
    if classes < 3:
        errors.append("password_too_weak")
    local = email.split("@")[0].lower() if email else ""
    if len(local) >= 3 and local in password.lower():
        errors.append("password_contains_email")
    return errors


TokenType = Literal["access", "refresh"]


def _encode(claims: dict[str, Any]) -> str:
    s = get_settings()
    return jwt.encode(claims, s.jwt_secret.get_secret_value(), algorithm=s.jwt_algorithm)


def create_access_token(user_id: uuid.UUID, role: str, soc_level: int) -> str:
    s = get_settings()
    now = datetime.now(UTC)
    return _encode(
        {
            "sub": str(user_id),
            "role": role,
            "soc": soc_level,
            "typ": "access",
            "iat": now,
            "nbf": now,
            "exp": now + timedelta(minutes=s.access_token_ttl_minutes),
            "iss": s.jwt_issuer,
            "aud": s.jwt_audience,
            "jti": uuid.uuid4().hex,
        }
    )


def create_refresh_token(user_id: uuid.UUID, family: uuid.UUID) -> tuple[str, str, datetime]:
    """Retourne (jeton, jti, expiration). Seul le hash du jti est stocké en base."""
    s = get_settings()
    now = datetime.now(UTC)
    jti = secrets.token_urlsafe(32)
    exp = now + timedelta(days=s.refresh_token_ttl_days)
    token = _encode(
        {
            "sub": str(user_id),
            "typ": "refresh",
            "fam": str(family),
            "jti": jti,
            "iat": now,
            "nbf": now,
            "exp": exp,
            "iss": s.jwt_issuer,
            "aud": s.jwt_audience,
        }
    )
    return token, jti, exp


def decode_token(token: str, expected: TokenType) -> dict[str, Any]:
    s = get_settings()
    claims = jwt.decode(
        token,
        s.jwt_secret.get_secret_value(),
        algorithms=[s.jwt_algorithm],
        audience=s.jwt_audience,
        issuer=s.jwt_issuer,
        options={"require": ["exp", "iat", "sub", "typ", "jti"]},
    )
    if claims.get("typ") != expected:
        raise jwt.InvalidTokenError("wrong token type")
    return claims


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()

from __future__ import annotations

from sqlalchemy import select

from app.core.security import hash_password, password_policy_errors, verify_password
from app.models.soc import LogEvent
from app.models.user import RefreshToken
from tests.conftest import STRONG_PASSWORD, register_and_login


def test_argon2id_hash_and_verify():
    h = hash_password(STRONG_PASSWORD)
    assert h.startswith("$argon2id$")
    assert verify_password(STRONG_PASSWORD, h)
    assert not verify_password("wrong", h)
    assert not verify_password("anything", None)


def test_password_policy():
    assert "password_too_short" in password_policy_errors("Abc1!")
    assert "password_too_weak" in password_policy_errors("abcdefghijklmnop")
    assert "password_contains_email" in password_policy_errors("Alice-Str0ng-Pass", "alice@x.io")
    assert password_policy_errors(STRONG_PASSWORD) == []


async def test_first_user_is_admin_then_users(client):
    r = await client.post("/api/v1/auth/register", json={"email": "Root@Example.org", "password": STRONG_PASSWORD})
    assert r.status_code == 201
    assert r.json()["role"] == "admin" and r.json()["soc_level"] == 3
    assert r.json()["email"] == "root@example.org"
    r = await client.post("/api/v1/auth/register", json={"email": "bob@example.org", "password": STRONG_PASSWORD})
    assert r.json()["role"] == "user" and r.json()["soc_level"] == 0
    assert "password" not in r.text and "hash" not in r.text


async def test_register_rejects_weak_and_duplicate(client):
    r = await client.post(
        "/api/v1/auth/register", json={"email": "a@b.io", "password": "short"}, headers={"Accept-Language": "en"}
    )
    assert r.status_code == 422 and r.json()["error"] == "password_too_short"
    assert r.json()["detail"] == "Password too short."
    await client.post("/api/v1/auth/register", json={"email": "a@b.io", "password": STRONG_PASSWORD})
    r = await client.post("/api/v1/auth/register", json={"email": "A@b.io", "password": STRONG_PASSWORD})
    assert r.status_code == 409
    assert r.json()["detail"] == "Cette adresse e-mail est déjà utilisée."


async def test_login_me_and_generic_error(client, session):
    tokens = await register_and_login(client, "carol@example.org")
    r = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert r.status_code == 200 and r.json()["email"] == "carol@example.org"
    bad_pw = await client.post("/api/v1/auth/login", json={"email": "carol@example.org", "password": "nope"})
    no_user = await client.post("/api/v1/auth/login", json={"email": "ghost@example.org", "password": "nope"})
    assert bad_pw.status_code == no_user.status_code == 401
    assert bad_pw.json() == no_user.json()  # pas d'énumération de comptes
    failures = (await session.scalars(select(LogEvent).where(LogEvent.outcome == "failure"))).all()
    assert len(failures) == 2 and all(e.category == "authentication" for e in failures)


async def test_protected_routes_require_token(client):
    assert (await client.get("/api/v1/auth/me")).status_code == 401
    r = await client.get("/api/v1/auth/me", headers={"Authorization": "Bearer not.a.jwt"})
    assert r.status_code == 401


async def test_refresh_rotation_and_reuse_detection(client, session):
    tokens = await register_and_login(client, "dave@example.org")
    r1 = await client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert r1.status_code == 200
    new = r1.json()
    # Réutiliser l'ancien refresh token => rejet + révocation de la famille entière
    r2 = await client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert r2.status_code == 401
    r3 = await client.post("/api/v1/auth/refresh", json={"refresh_token": new["refresh_token"]})
    assert r3.status_code == 401
    rows = (await session.scalars(select(RefreshToken))).all()
    assert rows and all(t.revoked_at is not None for t in rows)
    assert all(len(t.jti_hash) == 64 for t in rows)


async def test_access_token_cannot_be_used_as_refresh(client):
    tokens = await register_and_login(client, "erin@example.org")
    r = await client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["access_token"]})
    assert r.status_code == 401


async def test_logout_revokes(client):
    tokens = await register_and_login(client, "frank@example.org")
    h = {"Authorization": f"Bearer {tokens['access_token']}"}
    assert (
        await client.post("/api/v1/auth/logout", json={"refresh_token": tokens["refresh_token"]}, headers=h)
    ).status_code == 204
    r = await client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert r.status_code == 401


async def test_login_rate_limited(client):
    await client.post("/api/v1/auth/register", json={"email": "gina@example.org", "password": STRONG_PASSWORD})
    codes = [
        (await client.post("/api/v1/auth/login", json={"email": "gina@example.org", "password": "x"})).status_code
        for _ in range(12)
    ]
    assert codes[:10] == [401] * 10
    assert codes[-1] == 429


async def test_change_password_revokes_sessions(client):
    tokens = await register_and_login(client, "hank@example.org")
    h = {"Authorization": f"Bearer {tokens['access_token']}"}
    r = await client.post(
        "/api/v1/auth/me/password",
        headers=h,
        json={"current_password": STRONG_PASSWORD, "new_password": "An0ther-Str0ng-Pass!"},
    )
    assert r.status_code == 204
    r = await client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert r.status_code == 401


async def test_admin_user_management(client, admin_headers, user_headers):
    assert (await client.get("/api/v1/users", headers=user_headers)).status_code == 403
    users = (await client.get("/api/v1/users", headers=admin_headers)).json()
    alice = next(u for u in users if u["email"] == "alice@secforge.io")
    r = await client.patch(f"/api/v1/users/{alice['id']}", headers=admin_headers, json={"soc_level": 2})
    assert r.status_code == 200 and r.json()["soc_level"] == 2
    admin = next(u for u in users if u["role"] == "admin")
    r = await client.patch(f"/api/v1/users/{admin['id']}", headers=admin_headers, json={"role": "user"})
    assert r.status_code == 403


async def test_security_headers(client):
    r = await client.get("/healthz")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in r.headers["content-security-policy"]


async def test_registration_restricted_to_allowed_emails(client, settings, monkeypatch):
    monkeypatch.setattr(settings, "registration_allowed_emails", ["Owner@SecForge.io"])
    r = await client.post("/api/v1/auth/register", json={"email": "intrus@secforge.io", "password": STRONG_PASSWORD})
    assert r.status_code == 403
    r = await client.post("/api/v1/auth/register", json={"email": "owner@secforge.io", "password": STRONG_PASSWORD})
    assert r.status_code == 201 and r.json()["role"] == "admin"

"""Break-glass sign-in, sessions and logout through the HTTP API."""

from __future__ import annotations

from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.auth.sessions import SESSION_COOKIE
from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import AuditLog, UserSession
from bgk_vuln_radar.models.base import utcnow

from conftest import LocalAdmin, login

pytestmark = pytest.mark.db


async def test_login_sets_a_hardened_session_cookie(client: httpx.AsyncClient, make_admin) -> None:  # type: ignore[no-untyped-def]
    admin: LocalAdmin = await make_admin()
    response = await client.post(
        "/api/auth/local/login",
        json={"username": admin.username, "password": admin.password, "totp": admin.next_code()},
    )
    assert response.status_code == 200
    cookie = response.headers["set-cookie"]
    assert cookie.startswith(f"{SESSION_COOKIE}=")
    for attribute in ("HttpOnly", "Secure", "SameSite=strict", "Path=/"):
        assert attribute in cookie
    assert "Domain" not in cookie and "Max-Age" not in cookie
    info = response.json()
    assert info["user"]["is_admin"] and info["user"]["auth_source"] == "local"
    assert len(info["csrf_token"]) >= 43
    assert (await client.get("/api/session")).status_code == 200


async def test_the_same_answer_for_every_kind_of_failure(client: httpx.AsyncClient, make_admin) -> None:  # type: ignore[no-untyped-def]
    admin: LocalAdmin = await make_admin()
    attempts = [
        {"username": "nobody", "password": admin.password, "totp": "123456"},
        {"username": admin.username, "password": "wrong password", "totp": admin.next_code()},
        {"username": admin.username, "password": admin.password, "totp": "000000"},
    ]
    details = set()
    for body in attempts:
        response = await client.post("/api/auth/local/login", json=body)
        assert response.status_code == 401
        details.add(response.json()["detail"])
    assert len(details) == 1


async def test_lockout_after_five_failures(
    client: httpx.AsyncClient,
    make_admin,
    sessionmaker: async_sessionmaker[AsyncSession],  # type: ignore[no-untyped-def]
) -> None:
    admin: LocalAdmin = await make_admin()
    for _ in range(5):
        bad = {"username": admin.username, "password": "wrong", "totp": "000000"}
        assert (await client.post("/api/auth/local/login", json=bad)).status_code == 401
    good = {"username": admin.username, "password": admin.password, "totp": admin.next_code()}
    assert (await client.post("/api/auth/local/login", json=good)).status_code == 401, "locked"
    async with sessionmaker() as db:
        reasons = [e.details["reason"] for e in (await db.scalars(select(AuditLog).order_by(AuditLog.id))).all()]
    assert reasons == ["bad_password"] * 5 + ["locked"]


async def test_a_totp_code_works_only_once(client: httpx.AsyncClient, make_admin) -> None:  # type: ignore[no-untyped-def]
    admin: LocalAdmin = await make_admin()
    body = {"username": admin.username, "password": admin.password, "totp": admin.next_code()}
    assert (await client.post("/api/auth/local/login", json=body)).status_code == 200
    client.cookies.clear()
    assert (await client.post("/api/auth/local/login", json=body)).status_code == 401


async def test_logout_needs_the_csrf_token_and_ends_the_session(client: httpx.AsyncClient, make_admin) -> None:  # type: ignore[no-untyped-def]
    admin: LocalAdmin = await make_admin()
    info = await login(client, admin)
    assert (await client.post("/api/auth/logout")).status_code == 403
    assert (await client.post("/api/auth/logout", headers={"X-CSRF-Token": "guess"})).status_code == 403
    response = await client.post("/api/auth/logout", headers={"X-CSRF-Token": str(info["csrf_token"])})
    assert response.status_code == 204
    assert (await client.get("/api/session")).status_code == 401


async def test_idle_sessions_expire(
    client: httpx.AsyncClient,
    make_admin,  # type: ignore[no-untyped-def]
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    await login(client, await make_admin())
    async with sessionmaker() as db:
        idle = utcnow() - timedelta(minutes=settings.session_idle_minutes + 1)
        await db.execute(update(UserSession).values(last_seen_at=idle))
        await db.commit()
    assert (await client.get("/api/session")).status_code == 401
    async with sessionmaker() as db:
        assert (await db.scalars(select(UserSession))).all() == [], "expired session is deleted"


async def test_a_new_login_replaces_the_old_session(client: httpx.AsyncClient, make_admin) -> None:  # type: ignore[no-untyped-def]
    admin: LocalAdmin = await make_admin()
    await login(client, admin)
    old = client.cookies[SESSION_COOKIE]
    await login(client, admin)
    assert client.cookies[SESSION_COOKIE] != old
    client.cookies.set(SESSION_COOKIE, old, domain="radar.test")
    assert (await client.get("/api/session")).status_code == 401


async def test_validation_errors_do_not_echo_the_password(client: httpx.AsyncClient) -> None:
    response = await client.post(
        "/api/auth/local/login", json={"username": "x", "password": "very-secret-value", "totp": "abc"}
    )
    assert response.status_code == 422
    assert "very-secret-value" not in response.text


async def test_unknown_fields_are_rejected(client: httpx.AsyncClient) -> None:
    response = await client.post(
        "/api/auth/local/login", json={"username": "x", "password": "y", "totp": "123456", "is_admin": True}
    )
    assert response.status_code == 422

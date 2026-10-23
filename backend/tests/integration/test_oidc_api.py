"""Single sign-on through the HTTP API, against a fake identity provider."""

from __future__ import annotations

from collections.abc import Callable

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.auth.sessions import OIDC_STATE_COOKIE, SESSION_COOKIE
from bgk_vuln_radar.models import AppUser, AuditLog, TeamMember

from conftest import create_site, create_team
from fake_idp import CLIENT_ID, CLIENT_SECRET, ISSUER, FakeIdP

pytestmark = pytest.mark.db


@pytest.fixture
def settings_overrides() -> dict[str, object]:
    return {
        "oidc_issuer": ISSUER,
        "oidc_client_id": CLIENT_ID,
        "oidc_client_secret": SecretStr(CLIENT_SECRET),
        "oidc_group_map": {
            "GG-Radar-Admins": "admin",
            "GG-Radar-BGA": "site:bga:analyst",
            "GG-Radar-BGK-Linux": "team:bgk:linux:analyst",
            "GG-Radar-BGK-Gone": "team:bgk:gone:viewer",
        },
    }


@pytest.fixture
def idp(oidc_handler: dict[str, Callable[[httpx.Request], httpx.Response]]) -> FakeIdP:
    fake = FakeIdP()
    oidc_handler.update(fake.routes())
    return fake


CLAIMS = {
    "sub": "u-123",
    "name": "Erika Mustermann",
    "email": "erika@bgk-it.de",
    "groups": ["GG-Radar-BGA", "Domain Users"],
}


async def sign_in(
    client: httpx.AsyncClient, idp: FakeIdP, claims: dict[str, object], next_path: str = "/"
) -> httpx.Response:
    start = await client.get("/api/auth/oidc/login", params={"next": next_path})
    assert start.status_code == 303
    assert OIDC_STATE_COOKIE in start.headers["set-cookie"] and "SameSite=lax" in start.headers["set-cookie"]
    code, state = idp.authorize(start.headers["location"], claims)
    return await client.get("/api/auth/oidc/callback", params={"code": code, "state": state})


async def test_sign_in_creates_the_account_and_maps_groups(
    client: httpx.AsyncClient, idp: FakeIdP, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    await create_site(sessionmaker, "bga", "BG Ambulanz")
    response = await sign_in(client, idp, CLAIMS, next_path="/findings?site=bga")
    assert response.status_code == 303
    assert response.headers["location"] == "/findings?site=bga"
    assert SESSION_COOKIE in client.cookies
    info = (await client.get("/api/session")).json()
    assert info["user"]["display_name"] == "Erika Mustermann"
    assert info["user"]["is_admin"] is False
    assert info["sites"] == [{"slug": "bga", "name": "BG Ambulanz", "role": "analyst", "teams": []}]


async def test_team_groups_grant_team_roles_anew_at_each_sign_in(
    client: httpx.AsyncClient, idp: FakeIdP, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    bgk = await create_site(sessionmaker, "bgk", "Central hosting")
    await create_team(sessionmaker, bgk, "linux")
    windows = await create_team(sessionmaker, bgk, "windows")
    # A group for a team that does not exist (any more) is skipped.
    await sign_in(client, idp, {**CLAIMS, "groups": ["GG-Radar-BGK-Linux", "GG-Radar-BGK-Gone"]})
    info = (await client.get("/api/session")).json()
    linux = {"slug": "linux", "name": "Linux", "role": "analyst"}
    assert info["sites"] == [{"slug": "bgk", "name": "Central hosting", "role": None, "teams": [linux]}]

    # The next sign-in replaces what the IdP granted and keeps what was granted by hand.
    async with sessionmaker() as db:
        user_id = await db.scalar(select(AppUser.id).where(AppUser.subject == CLAIMS["sub"]))
        db.add(TeamMember(team_id=windows, user_id=user_id, source="manual", role="viewer"))
        await db.commit()
    client.cookies.clear()
    await sign_in(client, idp, {**CLAIMS, "groups": ["Domain Users"]})
    teams = (await client.get("/api/session")).json()["sites"][0]["teams"]
    assert teams == [{"slug": "windows", "name": "Windows", "role": "viewer"}]


async def test_admin_group_makes_an_admin(client: httpx.AsyncClient, idp: FakeIdP) -> None:
    await sign_in(client, idp, {**CLAIMS, "groups": ["GG-Radar-Admins"]})
    assert (await client.get("/api/session")).json()["user"]["is_admin"] is True


async def test_offsite_next_parameter_is_ignored(client: httpx.AsyncClient, idp: FakeIdP) -> None:
    response = await sign_in(client, idp, CLAIMS, next_path="//evil.example/phish")
    assert response.headers["location"] == "/"


async def test_callback_without_the_state_cookie_is_refused(client: httpx.AsyncClient, idp: FakeIdP) -> None:
    start = await client.get("/api/auth/oidc/login")
    code, state = idp.authorize(start.headers["location"], CLAIMS)
    client.cookies.clear()  # e.g. a login link sent to a victim
    response = await client.get("/api/auth/oidc/callback", params={"code": code, "state": state})
    assert response.headers["location"] == "/login?error=sso"
    assert SESSION_COOKIE not in client.cookies


async def test_state_can_be_used_once(client: httpx.AsyncClient, idp: FakeIdP) -> None:
    start = await client.get("/api/auth/oidc/login")
    code, state = idp.authorize(start.headers["location"], CLAIMS)
    first = await client.get("/api/auth/oidc/callback", params={"code": code, "state": state})
    assert first.headers["location"] == "/"
    client.cookies.delete(SESSION_COOKIE)
    client.cookies.set(OIDC_STATE_COOKIE, state, domain="radar.test")
    again = await client.get("/api/auth/oidc/callback", params={"code": code, "state": state})
    assert again.headers["location"] == "/login?error=sso"


async def test_wrong_nonce_is_refused_and_audited(
    client: httpx.AsyncClient, idp: FakeIdP, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    idp.overrides = {"nonce": "replayed-token"}
    response = await sign_in(client, idp, CLAIMS)
    assert response.headers["location"] == "/login?error=sso"
    async with sessionmaker() as db:
        entry = await db.scalar(select(AuditLog).where(AuditLog.action == "auth.login_failed"))
    assert entry is not None and "nonce" in entry.details["reason"]


async def test_idp_error_is_refused(client: httpx.AsyncClient, idp: FakeIdP) -> None:
    await client.get("/api/auth/oidc/login")
    response = await client.get("/api/auth/oidc/callback", params={"error": "access_denied"})
    assert response.headers["location"] == "/login?error=sso"


async def test_deactivated_accounts_cannot_sign_in(
    client: httpx.AsyncClient, idp: FakeIdP, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    await sign_in(client, idp, CLAIMS)
    async with sessionmaker() as db:
        await db.execute(update(AppUser).values(is_active=False))
        await db.commit()
    client.cookies.clear()
    response = await sign_in(client, idp, CLAIMS)
    assert response.headers["location"] == "/login?error=sso"
    assert SESSION_COOKIE not in client.cookies

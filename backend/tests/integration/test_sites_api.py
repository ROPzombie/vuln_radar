"""Sites, memberships, CSRF and authorization through the HTTP API."""

from __future__ import annotations

from typing import Annotated

import httpx
import pytest
from fastapi import Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.api.deps import SiteAccess, site_access
from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import AppUser, AuditLog, InventorySource, Site, Software, SoftwareTeam, Team
from matching_scenario import add_software

from conftest import create_site, create_team, login, sign_in_as

pytestmark = pytest.mark.db


def add_data_route(client: httpx.AsyncClient) -> None:
    """A stand-in for the routes that show a site's inventory and findings (phase 1)."""

    async def site_data(access: Annotated[SiteAccess, Depends(site_access("viewer"))]) -> dict[str, str | None]:
        return {"site": access.site.slug, "role": access.role}

    client.app.add_api_route("/api/sites/{slug}/data", site_data)  # type: ignore[attr-defined]


async def test_admin_creates_a_site(
    client: httpx.AsyncClient,
    make_admin,
    sessionmaker: async_sessionmaker[AsyncSession],  # type: ignore[no-untyped-def]
) -> None:
    info = await login(client, await make_admin())
    body = {"slug": "bga", "name": "BG Ambulanz"}
    assert (await client.post("/api/sites", json=body)).status_code == 403, "no CSRF token"
    response = await client.post("/api/sites", json=body, headers={"X-CSRF-Token": str(info["csrf_token"])})
    assert response.status_code == 201
    assert response.json()["role"] == "owner", "admins are owners of every site"
    again = await client.post("/api/sites", json=body, headers={"X-CSRF-Token": str(info["csrf_token"])})
    assert again.status_code == 409
    async with sessionmaker() as db:
        entry = await db.scalar(select(AuditLog).where(AuditLog.action == "site.create"))
    assert entry is not None and entry.details == body and entry.actor_name == "Breakglass"


async def test_cross_site_requests_are_refused_even_with_the_token(client: httpx.AsyncClient, make_admin) -> None:  # type: ignore[no-untyped-def]
    info = await login(client, await make_admin())
    response = await client.post(
        "/api/sites",
        json={"slug": "bga", "name": "BGA"},
        headers={"X-CSRF-Token": str(info["csrf_token"]), "Origin": "https://evil.example"},
    )
    assert response.status_code == 403


@pytest.mark.parametrize("slug", ["BGA", "-bga", "b", "bga/../x", "a" * 41])
async def test_invalid_slugs(client: httpx.AsyncClient, make_admin, slug: str) -> None:  # type: ignore[no-untyped-def]
    info = await login(client, await make_admin())
    response = await client.post(
        "/api/sites", json={"slug": slug, "name": "x"}, headers={"X-CSRF-Token": str(info["csrf_token"])}
    )
    assert response.status_code == 422


async def test_members_see_their_sites_only(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    await create_site(sessionmaker, "bga")
    await create_site(sessionmaker, "ubs")
    await sign_in_as(client, sessionmaker, settings, name="viewer", site_roles={"bga": "viewer"})
    assert [p["slug"] for p in (await client.get("/api/sites")).json()] == ["bga"]
    assert (await client.get("/api/sites/bga")).json()["role"] == "viewer"
    # Not a member: same answer as for a site that does not exist.
    assert (await client.get("/api/sites/ubs")).status_code == 404
    assert (await client.get("/api/sites/nope")).status_code == 404


async def test_admins_see_and_manage_every_site(
    client: httpx.AsyncClient,
    make_admin,
    sessionmaker: async_sessionmaker[AsyncSession],  # type: ignore[no-untyped-def]
) -> None:
    await create_site(sessionmaker, "bga")
    await create_site(sessionmaker, "bgk")
    add_data_route(client)
    admin = await make_admin()
    info = await login(client, admin)
    # No membership needed: admins are owners of every site.
    everything = [("bga", "owner"), ("bgk", "owner")]
    session_sites = (await client.get("/api/session")).json()["sites"]
    assert [(s["slug"], s["role"]) for s in session_sites] == everything
    assert [(s["slug"], s["role"]) for s in (await client.get("/api/sites")).json()] == everything
    for slug in ("bga", "bgk"):
        assert (await client.get(f"/api/sites/{slug}/data")).json() == {"site": slug, "role": "owner"}

    async with sessionmaker() as db:
        colleague = AppUser(
            auth_source="oidc", issuer="https://idp.test", subject="colleague", display_name="Colleague"
        )
        db.add(colleague)
        await db.commit()
    response = await client.put(
        f"/api/sites/bgk/members/{colleague.id}",
        json={"role": "owner"},
        headers={"X-CSRF-Token": str(info["csrf_token"])},
    )
    assert response.status_code == 200
    async with sessionmaker() as db:
        entry = await db.scalar(select(AuditLog).where(AuditLog.action == "site.member.set"))
    assert entry is not None and entry.actor_id == admin.id and entry.target_id == str(colleague.id)


async def test_sites_are_separate(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    await create_site(sessionmaker, "bga")
    await create_site(sessionmaker, "bgk")
    add_data_route(client)
    await sign_in_as(client, sessionmaker, settings, name="bga-owner", site_roles={"bga": "owner"})
    assert (await client.get("/api/sites/bga/data")).json() == {"site": "bga", "role": "owner"}
    # An owner of one site is an outsider everywhere else.
    for path in ("/api/sites/bgk", "/api/sites/bgk/members", "/api/sites/bgk/data"):
        assert (await client.get(path)).status_code == 404, path
    assert [s["slug"] for s in (await client.get("/api/session")).json()["sites"]] == ["bga"]


async def test_role_ladder(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    await create_site(sessionmaker, "bga")
    csrf = await sign_in_as(client, sessionmaker, settings, name="analyst", site_roles={"bga": "analyst"})
    headers = {"X-CSRF-Token": csrf}
    assert (await client.patch("/api/sites/bga", json={"name": "x"}, headers=headers)).status_code == 403
    assert (await client.get("/api/sites/bga/members")).status_code == 403
    assert (await client.post("/api/sites", json={"slug": "new", "name": "x"}, headers=headers)).status_code == 403
    assert (await client.get("/api/users")).status_code == 403
    assert (await client.get("/api/audit")).status_code == 403


async def test_owner_manages_members_but_does_not_archive(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    await create_site(sessionmaker, "bga")
    csrf = await sign_in_as(client, sessionmaker, settings, name="owner", site_roles={"bga": "owner"})
    headers = {"X-CSRF-Token": csrf}
    async with sessionmaker() as db:
        colleague = AppUser(
            auth_source="oidc", issuer="https://idp.test", subject="colleague", display_name="Colleague"
        )
        db.add(colleague)
        await db.commit()

    response = await client.put(f"/api/sites/bga/members/{colleague.id}", json={"role": "analyst"}, headers=headers)
    assert response.status_code == 200
    assert response.json()["role"] == "analyst" and response.json()["manual_role"] == "analyst"
    members = (await client.get("/api/sites/bga/members")).json()
    assert {m["display_name"]: m["role"] for m in members} == {"Colleague": "analyst", "owner": "owner"}

    assert (await client.patch("/api/sites/bga", json={"name": "BG Ambulanz"}, headers=headers)).status_code == 200
    assert (await client.patch("/api/sites/bga", json={"archived": True}, headers=headers)).status_code == 403
    deleted = await client.delete(f"/api/sites/bga/members/{colleague.id}", headers=headers)
    assert deleted.status_code == 204
    assert (await client.delete(f"/api/sites/bga/members/{colleague.id}", headers=headers)).status_code == 404


async def test_deactivating_a_user_ends_their_sessions(
    client: httpx.AsyncClient,
    make_admin,
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,  # type: ignore[no-untyped-def]
) -> None:
    other = httpx.AsyncClient(transport=client._transport, base_url="https://radar.test")  # second browser
    await sign_in_as(other, sessionmaker, settings, name="leaver")
    assert (await other.get("/api/session")).status_code == 200

    info = await login(client, await make_admin())
    users = {u["display_name"]: u for u in (await client.get("/api/users")).json()}
    response = await client.patch(
        f"/api/users/{users['leaver']['id']}",
        json={"is_active": False},
        headers={"X-CSRF-Token": str(info["csrf_token"])},
    )
    assert response.status_code == 200 and response.json()["is_active"] is False
    assert (await other.get("/api/session")).status_code == 401
    self_id = (await client.get("/api/session")).json()["user"]["id"]
    refused = await client.patch(
        f"/api/users/{self_id}", json={"is_active": False}, headers={"X-CSRF-Token": str(info["csrf_token"])}
    )
    assert refused.status_code == 400


async def test_admins_delete_a_site_with_everything_of_it(
    client: httpx.AsyncClient,
    make_admin,  # type: ignore[no-untyped-def]
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    await create_site(sessionmaker, "bga")
    test = await create_site(sessionmaker, "test", "Test site")
    linux = await create_team(sessionmaker, test, "linux")
    await add_software(
        sessionmaker, test, [("Ubuntu", "openssh-client", "1:8.9p1-3ubuntu0.6", "Ubuntu Linux 22.04")], team_id=linux
    )
    csrf = await sign_in_as(client, sessionmaker, settings, name="owner", site_roles={"test": "owner"})
    refused = await client.delete("/api/sites/test", headers={"X-CSRF-Token": csrf})
    assert refused.status_code == 403, "owners do not delete their site"

    info = await login(client, await make_admin())
    headers = {"X-CSRF-Token": str(info["csrf_token"])}
    assert (await client.delete("/api/sites/test", headers=headers)).status_code == 204
    assert (await client.delete("/api/sites/test", headers=headers)).status_code == 404
    assert [site["slug"] for site in (await client.get("/api/sites")).json()] == ["bga"]
    async with sessionmaker() as db:
        for model in (Team, InventorySource, Software, SoftwareTeam):
            assert await db.scalar(select(func.count()).select_from(model)) == 0, model.__name__
        assert await db.scalar(select(func.count()).select_from(Site)) == 1
        entry = await db.scalar(select(AuditLog).where(AuditLog.action == "site.delete"))
    assert entry is not None and entry.site_id == test
    assert entry.details == {"slug": "test", "name": "Test site", "software": 1, "findings": 0}

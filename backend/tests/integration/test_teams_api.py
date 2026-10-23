"""Teams inside a site: management, visibility and separation through the HTTP API."""

from __future__ import annotations

from typing import Annotated

import httpx
import pytest
from fastapi import Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.api.deps import SiteAccess, site_access
from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import AppUser, AuditLog

from conftest import create_site, create_team, login, sign_in_as

pytestmark = pytest.mark.db


def add_team_data_route(client: httpx.AsyncClient) -> None:
    """A stand-in for the routes that show software and findings by team (phase 1)."""

    async def team_data(access: Annotated[SiteAccess, Depends(site_access("viewer", teams=True))]) -> dict[str, object]:
        return {"whole_site": access.whole_site, "teams": sorted(str(team_id) for team_id in access.team_roles)}

    client.app.add_api_route("/api/sites/{slug}/team-data", team_data)  # type: ignore[attr-defined]


async def add_user(sessionmaker: async_sessionmaker[AsyncSession], name: str) -> AppUser:
    async with sessionmaker() as db:
        user = AppUser(auth_source="oidc", issuer="https://idp.test", subject=name, display_name=name)
        db.add(user)
        await db.commit()
        return user


async def test_owners_create_and_manage_teams(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    await create_site(sessionmaker, "bgk")
    csrf = await sign_in_as(client, sessionmaker, settings, name="owner", site_roles={"bgk": "owner"})
    headers = {"X-CSRF-Token": csrf}
    body = {"slug": "linux", "name": "Linux"}
    assert (await client.post("/api/sites/bgk/teams", json=body)).status_code == 403, "no CSRF token"
    created = await client.post("/api/sites/bgk/teams", json=body, headers=headers)
    assert created.status_code == 201 and created.json()["member_count"] == 0
    assert (await client.post("/api/sites/bgk/teams", json=body, headers=headers)).status_code == 409
    invalid = await client.post("/api/sites/bgk/teams", json={"slug": "Linux!", "name": "x"}, headers=headers)
    assert invalid.status_code == 422

    colleague = await add_user(sessionmaker, "Colleague")
    member_url = f"/api/sites/bgk/teams/linux/members/{colleague.id}"
    granted = await client.put(member_url, json={"role": "analyst"}, headers=headers)
    assert granted.status_code == 200 and granted.json()["manual_role"] == "analyst"
    owner = await client.put(member_url, json={"role": "owner"}, headers=headers)
    assert owner.status_code == 422, "teams have no owners: the site's owners manage them"
    assert [m["display_name"] for m in (await client.get("/api/sites/bgk/teams/linux/members")).json()] == ["Colleague"]
    assert (await client.get("/api/sites/bgk/teams")).json()[0]["member_count"] == 1
    renamed = await client.patch("/api/sites/bgk/teams/linux", json={"name": "Linux servers"}, headers=headers)
    assert renamed.json()["name"] == "Linux servers"

    people = (await client.get("/api/sites/bgk/people")).json()
    assert {p["display_name"]: (p["role"], [t["slug"] for t in p["teams"]]) for p in people} == {
        "Colleague": (None, ["linux"]),
        "owner": ("owner", []),
    }

    assert (await client.delete(member_url, headers=headers)).status_code == 204
    assert (await client.delete(member_url, headers=headers)).status_code == 404
    assert (await client.delete("/api/sites/bgk/teams/linux", headers=headers)).status_code == 204
    assert (await client.get("/api/sites/bgk/teams")).json() == []
    async with sessionmaker() as db:
        entries = (
            await db.scalars(select(AuditLog).where(AuditLog.action.startswith("team.")).order_by(AuditLog.id))
        ).all()
    assert [e.action for e in entries] == [
        "team.create",
        "team.member.set",
        "team.update",
        "team.member.remove",
        "team.delete",
    ]
    assert all(e.site_id is not None for e in entries)


async def test_team_members_see_their_own_teams_only(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    bgk = await create_site(sessionmaker, "bgk", "Central hosting")
    linux = await create_team(sessionmaker, bgk, "linux")
    await create_team(sessionmaker, bgk, "windows")
    bga = await create_site(sessionmaker, "bga")
    await create_team(sessionmaker, bga, "linux")
    add_team_data_route(client)
    await sign_in_as(client, sessionmaker, settings, name="tux", team_roles={"bgk/linux": "analyst"})

    own_team = [{"slug": "linux", "name": "Linux", "role": "analyst"}]
    sites = (await client.get("/api/sites")).json()
    assert [(s["slug"], s["role"], s["teams"]) for s in sites] == [("bgk", None, own_team)]
    session_sites = (await client.get("/api/session")).json()["sites"]
    assert session_sites == [{"slug": "bgk", "name": "Central hosting", "role": None, "teams": own_team}]
    assert (await client.get("/api/sites/bgk")).json()["teams"] == own_team
    assert [t["slug"] for t in (await client.get("/api/sites/bgk/teams")).json()] == ["linux"]
    assert (await client.get("/api/sites/bgk/teams/linux")).json()["role"] == "analyst"
    # Another team of the same site answers like a missing one.
    assert (await client.get("/api/sites/bgk/teams/windows")).status_code == 404
    assert (await client.get("/api/sites/bgk/team-data")).json() == {"whole_site": False, "teams": [str(linux)]}
    # Things of the whole site need a site role; the site itself is known, hence 403.
    for path in ("/api/sites/bgk/members", "/api/sites/bgk/people", "/api/sites/bgk/teams/linux/members"):
        assert (await client.get(path)).status_code == 403, path
    # A team of the same name in another site is another team.
    for path in ("/api/sites/bga", "/api/sites/bga/teams", "/api/sites/bga/teams/linux", "/api/sites/bga/team-data"):
        assert (await client.get(path)).status_code == 404, path


async def test_team_members_cannot_manage_teams(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    bgk = await create_site(sessionmaker, "bgk")
    await create_team(sessionmaker, bgk, "linux")
    csrf = await sign_in_as(client, sessionmaker, settings, name="tux", team_roles={"bgk/linux": "analyst"})
    headers = {"X-CSRF-Token": csrf}
    other = await add_user(sessionmaker, "Other")
    attempts = [
        client.post("/api/sites/bgk/teams", json={"slug": "mine", "name": "Mine"}, headers=headers),
        client.patch("/api/sites/bgk/teams/linux", json={"name": "Renamed"}, headers=headers),
        client.put(f"/api/sites/bgk/teams/linux/members/{other.id}", json={"role": "viewer"}, headers=headers),
        client.delete("/api/sites/bgk/teams/linux", headers=headers),
    ]
    for attempt in attempts:
        assert (await attempt).status_code == 403


async def test_site_roles_and_admins_see_every_team(
    client: httpx.AsyncClient,
    make_admin,
    sessionmaker: async_sessionmaker[AsyncSession],  # type: ignore[no-untyped-def]
    settings: Settings,
) -> None:
    bgk = await create_site(sessionmaker, "bgk")
    await create_team(sessionmaker, bgk, "linux")
    await create_team(sessionmaker, bgk, "windows")
    add_team_data_route(client)
    async with httpx.AsyncClient(transport=client._transport, base_url="https://radar.test") as officer:
        await sign_in_as(officer, sessionmaker, settings, name="officer", site_roles={"bgk": "viewer"})
        assert [t["slug"] for t in (await officer.get("/api/sites/bgk/teams")).json()] == ["linux", "windows"]
        assert (await officer.get("/api/sites/bgk/team-data")).json() == {"whole_site": True, "teams": []}
        assert (await officer.get("/api/sites/bgk/teams/linux/members")).status_code == 403, "owners manage teams"

    await login(client, await make_admin())
    assert [t["slug"] for t in (await client.get("/api/sites/bgk/teams")).json()] == ["linux", "windows"]
    assert (await client.get("/api/sites/bgk/team-data")).json() == {"whole_site": True, "teams": []}
    assert (await client.get("/api/sites/bgk/teams/windows/members")).json() == []


async def test_a_team_role_opens_team_routes_but_not_site_routes(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    bgk = await create_site(sessionmaker, "bgk")
    await create_team(sessionmaker, bgk, "linux")

    async def team_work(access: Annotated[SiteAccess, Depends(site_access("analyst", teams=True))]) -> str | None:
        return access.role

    async def site_work(access: Annotated[SiteAccess, Depends(site_access("analyst"))]) -> str | None:
        return access.role

    client.app.add_api_route("/api/sites/{slug}/team-work", team_work)  # type: ignore[attr-defined]
    client.app.add_api_route("/api/sites/{slug}/site-work", site_work)  # type: ignore[attr-defined]
    await sign_in_as(
        client, sessionmaker, settings, name="tux", site_roles={"bgk": "viewer"}, team_roles={"bgk/linux": "analyst"}
    )
    # Let in as a site viewer: the route decides per object with SiteAccess.role_for.
    assert (await client.get("/api/sites/bgk/team-work")).json() == "viewer"
    assert (await client.get("/api/sites/bgk/site-work")).status_code == 403


async def test_archiving_a_site_closes_it_for_its_teams(
    client: httpx.AsyncClient,
    make_admin,
    sessionmaker: async_sessionmaker[AsyncSession],  # type: ignore[no-untyped-def]
    settings: Settings,
) -> None:
    bgk = await create_site(sessionmaker, "bgk")
    await create_team(sessionmaker, bgk, "linux")
    async with httpx.AsyncClient(transport=client._transport, base_url="https://radar.test") as tux:
        await sign_in_as(tux, sessionmaker, settings, name="tux", team_roles={"bgk/linux": "viewer"})
        assert [s["slug"] for s in (await tux.get("/api/sites")).json()] == ["bgk"]

        info = await login(client, await make_admin())
        archived = await client.patch(
            "/api/sites/bgk", json={"archived": True}, headers={"X-CSRF-Token": str(info["csrf_token"])}
        )
        assert archived.status_code == 200
        assert (await tux.get("/api/sites")).json() == []
        assert (await tux.get("/api/sites/bgk/teams")).status_code == 404

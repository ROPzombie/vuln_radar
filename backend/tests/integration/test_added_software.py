"""Software Rapid7 does not see: entries added by hand and lists from files; who changes what, and their findings."""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.matching.engine import match_site
from bgk_vuln_radar.models import AuditLog, Finding, FindingEvent, InventoryImport, Software
from findings_scenario import cve, two_teams

from conftest import create_site, create_team, sign_in_as

pytestmark = pytest.mark.db

NETSCALER = {"vendor": "Citrix", "product": "NetScaler ADC", "version": "14.1-21.57", "exposure": "internet-facing"}


async def site_with_teams(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    site = await create_site(sessionmaker, "bga")
    for team in ("network", "ot"):
        await create_team(sessionmaker, site, team)


async def added(client: httpx.AsyncClient, **query: Any) -> list[dict[str, Any]]:
    response = await client.get("/api/sites/bga/software", params={"origin": "manual", **query})
    assert response.status_code == 200, response.text
    items: list[dict[str, Any]] = response.json()["items"]
    return items


async def test_analysts_add_software_by_hand_for_their_teams(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    await site_with_teams(sessionmaker)
    csrf = await sign_in_as(client, sessionmaker, settings, name="net", team_roles={"bga/network": "analyst"})
    headers = {"X-CSRF-Token": csrf}

    async def add(teams: list[str], **entry: Any) -> httpx.Response:
        return await client.post("/api/sites/bga/software", json={"entries": [entry], "teams": teams}, headers=headers)

    assert (await add(["ot"], **NETSCALER)).status_code == 403  # another team's
    assert (await add([], **NETSCALER)).status_code == 403  # nobody's: the site's analysts only
    response = await add(["network"], **NETSCALER, notes="both HA nodes", review_by="2027-04-27")
    assert response.status_code == 201, response.text
    assert response.json() == {"added": 1, "existing": 0}
    assert (await add(["network"], **NETSCALER)).json() == {"added": 0, "existing": 1}
    (entry,) = await added(client)
    assert (entry["origin"], entry["source"], entry["notes"], entry["review_by"]) == (
        "manual",
        "Added by hand",
        "both HA nodes",
        "2027-04-27",
    )
    assert (entry["changed_by"], entry["may_change"], [t["slug"] for t in entry["teams"]]) == ("net", True, ["network"])
    async with sessionmaker() as db:
        jobs = (await db.execute(text("SELECT task_name FROM procrastinate_jobs"))).scalars().all()
        actions = (await db.scalars(select(AuditLog.action).where(AuditLog.action.like("software.%")))).all()
    assert set(jobs) == {"radar.match"} and actions == ["software.add", "software.add"]

    # Team OT runs the same appliance: one entry, owned by both.
    csrf = await sign_in_as(client, sessionmaker, settings, name="ot", team_roles={"bga/ot": "analyst"})
    headers = {"X-CSRF-Token": csrf}
    assert (await add(["ot"], **NETSCALER)).json() == {"added": 0, "existing": 1}
    (entry,) = await added(client)
    assert [t["slug"] for t in entry["teams"]] == ["ot"]  # members of teams see their own teams only
    url = f"/api/sites/bga/software/{entry['id']}"
    newer = {**NETSCALER, "version": "14.1-29.72", "notes": "updated"}
    assert (await client.put(url, json={**newer, "teams": ["ot"]}, headers=headers)).status_code == 403  # drops network
    changed = await client.put(url, json={**newer, "teams": ["network", "ot"]}, headers=headers)
    assert changed.status_code == 204, changed.text
    assert (await client.delete(url, headers=headers)).status_code == 403  # team Network's too

    viewer = await sign_in_as(client, sessionmaker, settings, name="vic", site_roles={"bga": "viewer"})
    assert (await add(["ot"], **NETSCALER)).status_code == 403
    (entry,) = await added(client)
    assert (entry["version"], entry["may_change"], entry["changed_by"]) == ("14.1-29.72", False, "ot")
    assert (await client.delete(url, headers={"X-CSRF-Token": viewer})).status_code == 403

    csrf = await sign_in_as(client, sessionmaker, settings, name="ana", site_roles={"bga": "analyst"})
    headers = {"X-CSRF-Token": csrf}
    gadget = {"vendor": "Fortinet", "product": "FortiGate", "version": ""}  # any version
    assert (await add([], **gadget)).json() == {"added": 1, "existing": 0}
    clash = await client.put(url, json={**gadget, "teams": []}, headers=headers)
    assert clash.status_code == 409  # that software is added by hand already
    assert (await client.delete(url, headers=headers)).status_code == 204
    assert [entry["product"] for entry in await added(client)] == ["FortiGate"]

    await sign_in_as(client, sessionmaker, settings, name="net2", team_roles={"bga/network": "analyst"})
    assert await added(client) == []  # FortiGate is no team's: the site's roles see it
    async with sessionmaker() as db:
        actions = (await db.scalars(select(AuditLog.action).where(AuditLog.action.like("software.%")))).all()
    assert actions.count("software.change") == 1 and actions.count("software.remove") == 1


async def test_a_list_from_a_file_replaces_its_entries_and_keeps_the_rest(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    await site_with_teams(sessionmaker)
    csrf = await sign_in_as(client, sessionmaker, settings, name="ot", team_roles={"bga/ot": "analyst"})
    headers = {"X-CSRF-Token": csrf}
    scalance = {"vendor": "Siemens", "product": "SCALANCE X200", "version": "4.2", "platform": "", "installations": 3}
    nport = {"vendor": "Moxa", "product": "NPort 5110", "version": "2.10", "exposure": "internal"}
    body = {"name": "OT appliances", "team": "ot", "rows": [scalance, scalance, nport]}
    first = await client.post("/api/sites/bga/lists", json=body, headers=headers)
    assert first.status_code == 200, first.text
    listed = first.json()
    assert (listed["entries"], listed["team"]["slug"], listed["may_change"]) == (2, "ot", True)
    imported = listed["last_import"]
    assert (imported["added"], imported["is_baseline"], imported["imported_by"]) == (2, True, "ot")
    async with sessionmaker() as db:
        entries = {s.product: s for s in await db.scalars(select(Software))}
    assert entries["SCALANCE X200"].installations == 6  # twice in the file
    nport_id = entries["NPort 5110"].id

    # The next import replaces the list ("ot appliances" is the same list): NPort stays the same entry.
    eds = {"vendor": "Moxa", "product": "EDS-408A", "version": "5.0"}
    again = {"name": "ot appliances", "team": "ot", "rows": [nport, eds]}
    second = (await client.post("/api/sites/bga/lists", json=again, headers=headers)).json()
    assert (second["name"], second["entries"]) == ("OT appliances", 2)
    assert (second["last_import"]["added"], second["last_import"]["removed"]) == (1, 1)
    assert not second["last_import"]["is_baseline"]
    async with sessionmaker() as db:
        entries = {s.product: s for s in await db.scalars(select(Software))}
    assert set(entries) == {"NPort 5110", "EDS-408A"} and entries["NPort 5110"].id == nport_id
    assert (await client.get("/api/sites/bga/software", params={"origin": "file"})).json()["total"] == 2

    # Team Network neither sees nor replaces team OT's list; it imports its own.
    csrf = await sign_in_as(client, sessionmaker, settings, name="net", team_roles={"bga/network": "analyst"})
    headers = {"X-CSRF-Token": csrf}
    assert (await client.get("/api/sites/bga/lists")).json() == []
    assert (await client.post("/api/sites/bga/lists", json=again, headers=headers)).status_code == 403
    taken = {**again, "team": "network"}
    assert (await client.post("/api/sites/bga/lists", json=taken, headers=headers)).status_code == 403
    switches = {"name": "Switches", "team": "network", "rows": [eds]}
    assert (await client.post("/api/sites/bga/lists", json=switches, headers=headers)).status_code == 200
    assert [entry["name"] for entry in (await client.get("/api/sites/bga/lists")).json()] == ["Switches"]
    # Lists are not added by hand: only their next import changes them.
    (item,) = (await client.get("/api/sites/bga/software", params={"origin": "file"})).json()["items"]
    assert (item["source"], item["may_change"]) == ("Switches", False)
    assert (await client.delete(f"/api/sites/bga/software/{item['id']}", headers=headers)).status_code == 404

    csrf = await sign_in_as(client, sessionmaker, settings, name="ana", site_roles={"bga": "analyst"})
    lists = {entry["name"]: entry for entry in (await client.get("/api/sites/bga/lists")).json()}
    assert sorted(lists) == ["OT appliances", "Switches"]
    removed = await client.delete(
        f"/api/sites/bga/lists/{lists['OT appliances']['id']}", headers={"X-CSRF-Token": csrf}
    )
    assert removed.status_code == 204
    async with sessionmaker() as db:
        assert {s.product for s in await db.scalars(select(Software))} == {"EDS-408A"}
        assert len((await db.scalars(select(InventoryImport))).all()) == 1  # the removed list's imports went with it


async def test_findings_of_software_added_by_hand_are_listed_without_news(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    found = await two_teams(sessionmaker)  # matched: the baseline
    csrf = await sign_in_as(client, sessionmaker, settings, name="ana", site_roles={"bga": "analyst"})
    entries = [
        {"vendor": "Acme", "product": "Widget", "version": "1.5", "exposure": "dmz"},
        {"vendor": "Acme", "product": "Gadget", "version": ""},  # any version
    ]
    response = await client.post(
        "/api/sites/bga/software", json={"entries": entries, "teams": ["linux"]}, headers={"X-CSRF-Token": csrf}
    )
    assert response.status_code == 201, response.text
    await match_site(sessionmaker, found["site"])
    async with sessionmaker() as db:
        added_ids = set(
            await db.scalars(
                select(Software.id).where(Software.product.in_(["Widget", "Gadget"]), Software.changed_by == "ana")
            )
        )
        findings = (await db.scalars(select(Finding).where(Finding.software_id.in_(added_ids)))).all()
        events = (await db.scalars(select(FindingEvent))).all()
    assert sorted((f.product, f.vuln_id, f.confidence, f.is_baseline) for f in findings) == [
        ("Gadget", "CVE-2025-2001", "probable", True),  # any version: whatever the fix, probable
        ("Widget", "CVE-2025-1001", "confirmed", True),
        ("Widget", "CVE-2025-1002", "confirmed", True),
    ]
    assert events == []  # whoever added them knows

    # News about them is news.
    await cve(sessionmaker, "CVE-2025-1003", "Widget", "3.0", 7.5)
    await match_site(sessionmaker, found["site"])
    async with sessionmaker() as db:
        rows = await db.execute(
            select(Finding.software_id, FindingEvent.kind)
            .join(Finding, Finding.id == FindingEvent.finding_id)
            .where(Finding.vuln_id == "CVE-2025-1003")
        )
        news = {(software_id in added_ids, kind) for software_id, kind in rows}
    assert news == {(True, "new"), (False, "new")}

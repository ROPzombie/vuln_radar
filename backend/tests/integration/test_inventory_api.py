"""The Rapid7 import and the software inventory through the HTTP API: who sees and changes what."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.inventory.rapid7 import run_dir
from bgk_vuln_radar.inventory.runs import import_files
from bgk_vuln_radar.matching.engine import FILTERED, match_site
from bgk_vuln_radar.models import AuditLog, Finding, FindingEvent, Software
from findings_scenario import two_teams
from rapid7_export import Scenario, create_scenario, new_run, scenario_machines, write_export

from conftest import login, sign_in_as

pytestmark = pytest.mark.db


@pytest.fixture
async def imported(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, tmp_path: Path) -> Scenario:
    scenario = await create_scenario(sessionmaker)
    staged = settings.model_copy(update={"rapid7_staging_dir": tmp_path})
    run_id = await new_run(sessionmaker)
    write_export(run_dir(tmp_path, run_id), scenario_machines())
    await import_files(staged, sessionmaker, run_id)
    return scenario


async def test_admins_see_the_import_and_choose_groups(
    client: httpx.AsyncClient,
    make_admin,
    sessionmaker: async_sessionmaker[AsyncSession],  # type: ignore[no-untyped-def]
    imported: Scenario,
) -> None:
    info = await login(client, await make_admin())
    headers = {"X-CSRF-Token": str(info["csrf_token"])}
    status = (await client.get("/api/rapid7")).json()
    assert status["runs"][0]["status"] == "done"
    assert (status["groups"], status["machines"], status["machines_with_software"]) == (5, 5, 4)

    groups = {g["name"]: g for g in (await client.get("/api/rapid7/groups")).json()}
    assert groups["BGK all"]["sites"] == ["bgk"] and groups["DMZ"]["exposure"] == "dmz"
    changed = await client.put(
        "/api/rapid7/exposure", json={"group": "BGK Windows", "exposure": "internal"}, headers=headers
    )
    assert changed.json()["exposure"] == "internal"
    unknown = await client.put("/api/rapid7/exposure", json={"group": "Nope", "exposure": "dmz"}, headers=headers)
    assert unknown.status_code == 404

    preview = (
        await client.post("/api/rapid7/preview", json={"groups": ["BGK Linux"], "site": "bga"}, headers=headers)
    ).json()
    assert preview == {
        "machines": 2,
        "machines_with_software": 2,
        "overlaps": [{"slug": "bgk", "name": "Central hosting", "machines": 2}],
    }

    refused = await client.put("/api/sites/bga/rapid7", json={"groups": ["BGA all", "Nope"]}, headers=headers)
    assert refused.status_code == 422
    chosen = await client.put("/api/sites/bga/rapid7", json={"groups": ["BGA all", "DMZ"]}, headers=headers)
    assert chosen.status_code == 200 and chosen.json()["groups"] == ["BGA all", "DMZ"]

    assert (await client.post("/api/rapid7/sync", headers=headers)).json() == {"queued": True}
    assert (await client.post("/api/rapid7/sync", headers=headers)).json() == {"queued": False}, "one waiting run"
    async with sessionmaker() as db:
        jobs = (await db.execute(text("SELECT task_name, queue_name FROM procrastinate_jobs"))).all()
    assert [tuple(job) for job in jobs] == [("radar.rapid7_fetch", "ingest")]


async def test_owners_choose_their_teams_groups_among_their_own(
    client: httpx.AsyncClient,
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
    imported: Scenario,
) -> None:
    csrf = await sign_in_as(client, sessionmaker, settings, name="owner", site_roles={"bgk": "owner"})
    headers = {"X-CSRF-Token": csrf}
    rapid7 = (await client.get("/api/sites/bgk/rapid7")).json()
    assert rapid7["groups"] == ["BGK all"]
    assert {g["name"]: g["machines"] for g in rapid7["site_groups"]} == {
        "BGK all": 3,
        "BGK Linux": 2,
        "BGK Windows": 1,
        "DMZ": 1,
    }, "only the groups of the site's own machines"
    assert rapid7["last_import"]["is_baseline"] is True
    assert (await client.put("/api/sites/bgk/rapid7", json={"groups": ["BGA all"]}, headers=headers)).status_code == 403
    other_site = await client.put("/api/sites/bgk/teams/linux/rapid7", json={"groups": ["BGA all"]}, headers=headers)
    assert other_site.status_code == 422
    team = await client.put("/api/sites/bgk/teams/linux/rapid7", json={"groups": ["BGK Linux", "DMZ"]}, headers=headers)
    assert team.status_code == 200 and team.json()["rapid7_groups"] == ["BGK Linux", "DMZ"]

    everything = (await client.get("/api/sites/bgk/software", params={"limit": 500})).json()
    assert everything["total"] == 9
    assert (await client.get("/api/sites/bgk/software", params={"unassigned": True})).json()["total"] == 0
    summary = (await client.get("/api/sites/bgk/software/summary")).json()
    assert summary["entries"] == 9 and summary["unassigned"] == 0
    assert {p["name"] for p in summary["platforms"]} == {"Ubuntu Linux 24.04", "Microsoft Windows Server 2022"}


async def test_team_members_see_their_own_software_only(
    client: httpx.AsyncClient,
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
    imported: Scenario,
) -> None:
    await sign_in_as(client, sessionmaker, settings, name="tux", team_roles={"bgk/linux": "analyst"})
    page = (await client.get("/api/sites/bgk/software")).json()
    assert page["total"] == 6
    assert {item["product"] for item in page["items"]} == {"openssl", "nginx", "Linux"}
    assert all([team["slug"] for team in item["teams"]] == ["linux"] for item in page["items"])
    dmz = (await client.get("/api/sites/bgk/software", params={"exposure": "dmz"})).json()
    assert dmz["total"] == 3
    search = (await client.get("/api/sites/bgk/software", params={"q": "NGIN"})).json()
    assert search["total"] == 2
    assert (await client.get("/api/sites/bgk/software", params={"team": "windows"})).status_code == 404
    assert (await client.get("/api/sites/bgk/software", params={"unassigned": True})).status_code == 403
    summary = (await client.get("/api/sites/bgk/software/summary")).json()
    assert summary["entries"] == 6 and summary["unassigned"] is None
    # The site's selection and its other teams' groups are for roles of the whole site.
    assert (await client.get("/api/sites/bgk/rapid7")).status_code == 403
    # Another site does not exist for them.
    assert (await client.get("/api/sites/bga/software")).status_code == 404


async def test_entries_no_team_owns_are_for_the_whole_site(
    client: httpx.AsyncClient,
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
    imported: Scenario,
) -> None:
    await sign_in_as(client, sessionmaker, settings, name="officer", site_roles={"bga": "viewer"})
    unassigned = (await client.get("/api/sites/bga/software", params={"unassigned": True})).json()
    assert unassigned["total"] == 4, "BGA has no teams: everything is unassigned"
    lockapp = (await client.get("/api/sites/bga/software", params={"q": "LockApp"})).json()["items"][0]
    assert (lockapp["type"], lockapp["platform"]) == ("Application Management", "Microsoft Windows 11 Enterprise")
    oses = (await client.get("/api/sites/bga/software", params={"os": True})).json()
    assert {item["platform"] for item in oses["items"]} == {"Microsoft Windows 11 Enterprise", "AlmaLinux 9.7"}


async def test_owners_choose_what_the_noise_filter_leaves_out(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, imported: Scenario
) -> None:
    viewer = await sign_in_as(client, sessionmaker, settings, name="vic", site_roles={"bga": "viewer"})
    kinds = {(k["type"], k["family"]): k for k in (await client.get("/api/sites/bga/noise")).json()["kinds"]}
    store = kinds[("Application Management", "Intune Store App")]
    assert (store["entries"], store["in_filter"], store["filtered"]) == (1, True, True)
    assert (kinds[("Browser Add-On", "")]["entries"], kinds[("Browser Add-On", "")]["in_filter"]) == (0, True)
    (lockapp,) = (await client.get("/api/sites/bga/software", params={"q": "LockApp"})).json()["items"]
    assert lockapp["filtered"]  # still listed, marked
    refused = await client.put("/api/sites/bga/noise", json={"kinds": []}, headers={"X-CSRF-Token": viewer})
    assert refused.status_code == 403

    owner = await sign_in_as(client, sessionmaker, settings, name="olga", site_roles={"bga": "owner"})
    headers = {"X-CSRF-Token": owner}
    everything = await client.put("/api/sites/bga/noise", json={"kinds": [{"type": "", "family": ""}]}, headers=headers)
    assert everything.status_code == 422  # it would leave out all software without a type
    changed = await client.put("/api/sites/bga/noise", json={"kinds": [{"type": "Browser Add-On"}]}, headers=headers)
    assert changed.status_code == 200, changed.text
    kinds = {(k["type"], k["family"]): k for k in changed.json()["kinds"]}
    assert not kinds[("Application Management", "Intune Store App")]["filtered"]
    async with sessionmaker() as db:
        lock = await db.scalar(select(Software).where(Software.product == "Microsoft.LockApp"))
        jobs = (await db.execute(text("SELECT task_name, args FROM procrastinate_jobs"))).all()
        actions = (await db.scalars(select(AuditLog.action).where(AuditLog.action == "site.noise_filter"))).all()
    assert lock is not None and lock.changed_at is not None  # back in: the matching brings no news of it
    assert [tuple(job) for job in jobs] == [("radar.match", {"site": str(imported.bga)})]
    assert actions == ["site.noise_filter"]


async def test_the_noise_filter_leaves_its_kinds_out_of_matching(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    found = await two_teams(sessionmaker)  # Widget 1.0 has CVE-2025-1001 and CVE-2025-1002
    async with sessionmaker() as db:  # as Rapid7 calls a Microsoft Store app
        kind = {"type": "Application Management", "family": "Intune Store App"}
        await db.execute(update(Software).where(Software.product == "Widget").values(**kind))
        await db.commit()
    await match_site(sessionmaker, found["site"])

    async def widget() -> dict[str, tuple[str, str | None]]:
        async with sessionmaker() as db:
            rows = await db.scalars(select(Finding).where(Finding.product == "Widget"))
            return {f.vuln_id: (f.status, f.status_reason) for f in rows}

    assert await widget() == {cve: ("resolved", FILTERED) for cve in ("CVE-2025-1001", "CVE-2025-1002")}
    # Its owners let Store apps in again: the findings come back, without news.
    csrf = await sign_in_as(client, sessionmaker, settings, name="olga", site_roles={"bga": "owner"})
    response = await client.put("/api/sites/bga/noise", json={"kinds": []}, headers={"X-CSRF-Token": csrf})
    assert response.status_code == 200, response.text
    await match_site(sessionmaker, found["site"])
    assert await widget() == {cve: ("new", None) for cve in ("CVE-2025-1001", "CVE-2025-1002")}
    async with sessionmaker() as db:
        assert (await db.scalars(select(FindingEvent))).all() == []

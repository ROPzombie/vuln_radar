"""The radar against the database: the news of a window by software entry, whose news, what triage settled."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.matching.engine import match_site
from bgk_vuln_radar.models import (
    Finding,
    FindingEvent,
    KevEntry,
    NucleiTemplate,
    Rapid7Detection,
    Rapid7DetectionTeam,
    Software,
    Team,
    VulnAffected,
    Vulnerability,
)
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.notify.recipients import Scope
from bgk_vuln_radar.notify.report import digest_report
from findings_scenario import two_teams
from matching_scenario import U22, add_software, load_distro_feeds

from conftest import create_site, sign_in_as

pytestmark = pytest.mark.db


async def news(
    sessionmaker: async_sessionmaker[AsyncSession], found: dict[str, Any], *events: tuple[str, str, int]
) -> None:
    """Events as matchings record them: (CVE, kind, hours ago)."""
    now = utcnow()
    async with sessionmaker() as db:
        for cve_id, kind, hours in events:
            db.add(
                FindingEvent(
                    site_id=found["site"],
                    finding_id=uuid.UUID(found[cve_id]),
                    kind=kind,
                    priority="P2",
                    previous="P4" if kind == "raised" else None,
                    at=now - timedelta(hours=hours),
                )
            )
        await db.commit()


def products(radar: dict[str, Any]) -> list[str]:
    return [entry["software"]["product"] for entry in radar["entries"]]


async def test_the_news_of_a_window_by_software_entry(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    found = await two_teams(sessionmaker)
    await news(
        sessionmaker, found, ("CVE-2025-1001", "raised", 2), ("CVE-2025-1002", "new", 30), ("CVE-2025-2001", "new", 100)
    )
    async with sessionmaker() as db:
        db.add(KevEntry(cve_id="CVE-2025-1001", date_added=utcnow().date()))
        await db.commit()
    await sign_in_as(client, sessionmaker, settings, name="ana", site_roles={"bga": "analyst"})

    day = (await client.get("/api/sites/bga/radar")).json()
    assert (day["p1"], day["p2"], day["p3"], day["p4"], day["kev"], day["more"]) == (0, 1, 0, 0, 1, 0)
    (widget,) = day["entries"]
    assert (widget["software"]["product"], widget["priority"], widget["update_to"]) == ("Widget", "P2", "2.0")
    changes = [(f["vuln_id"], f["kind"], f["previous"], f["kev"], f["rapid7"]) for f in widget["findings"]]
    assert changes == [("CVE-2025-1001", "raised", "P4", True, "unknown")]  # Rapid7's content is not loaded

    # A week: both entries, the most urgent first; the update for all of Widget's news.
    week = (await client.get("/api/sites/bga/radar", params={"hours": 168})).json()
    assert products(week) == ["Widget", "Gadget"]
    assert [(e["p2"], e["p4"], e["update_to"]) for e in week["entries"]] == [(1, 1, "2.1"), (0, 1, "5.0")]
    assert (await client.get("/api/sites/bga/radar", params={"hours": 12})).status_code == 422


async def test_each_sees_their_news_and_not_what_triage_settled(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    found = await two_teams(sessionmaker)
    await news(sessionmaker, found, ("CVE-2025-1001", "new", 1), ("CVE-2025-2001", "new", 1))
    await sign_in_as(client, sessionmaker, settings, name="win", team_roles={"bga/windows": "viewer"})
    theirs = (await client.get("/api/sites/bga/radar")).json()
    assert products(theirs) == ["Gadget"]  # their team's software
    assert [(t["slug"], t["p4"]) for t in theirs["teams"]] == [("windows", 1)]
    assert (await client.get("/api/sites/bga/radar", params={"team": "linux"})).status_code == 404

    csrf = await sign_in_as(client, sessionmaker, settings, name="ana", site_roles={"bga": "analyst"})
    site = (await client.get("/api/sites/bga/radar")).json()
    assert [(t["slug"], t["p2"], t["p4"]) for t in site["teams"]] == [("linux", 1, 0), ("windows", 0, 1)]
    assert products((await client.get("/api/sites/bga/radar", params={"team": "linux"})).json()) == ["Widget"]
    settle = {"status": "not_affected", "reason": "not loaded", "finding_ids": [found["CVE-2025-1001"]]}
    await client.post("/api/sites/bga/findings/triage", json=settle, headers={"X-CSRF-Token": csrf})
    assert products((await client.get("/api/sites/bga/radar")).json()) == ["Gadget"]

    async with sessionmaker() as db:  # Widget updated: its two findings resolve
        await db.execute(update(Software).where(Software.product == "Widget").values(version="2.1"))
        await db.commit()
    await match_site(sessionmaker, found["site"])
    assert (await client.get("/api/sites/bga/radar")).json()["resolved"] == 2


async def test_what_the_radar_counts_as_resolved_the_findings_show(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    found = await two_teams(sessionmaker)
    async with sessionmaker() as db:  # both updated: their findings resolve
        await db.execute(update(Software).where(Software.product == "Widget").values(version="2.1"))
        await db.execute(update(Software).where(Software.product == "Gadget").values(version="5.0"))
        await db.commit()
    await match_site(sessionmaker, found["site"])
    async with sessionmaker() as db:  # ... one of Widget's two days ago
        earlier = utcnow() - timedelta(days=2)
        await db.execute(update(Finding).where(Finding.vuln_id == "CVE-2025-1002").values(resolved_at=earlier))
        await db.commit()
    await sign_in_as(client, sessionmaker, settings, name="ana", site_roles={"bga": "analyst"})

    async def resolved(hours: int, **more: str) -> tuple[int, list[str]]:
        """The radar's count for a window, and the findings its tile leads to."""
        radar = (await client.get("/api/sites/bga/radar", params={"hours": hours, **more})).json()
        asked = {"status": "resolved", "resolved_since": radar["since"], **more}
        listed = (await client.get("/api/sites/bga/findings", params=asked)).json()
        assert listed["total"] == radar["resolved"]
        return radar["resolved"], sorted(f["vuln_id"] for f in listed["items"])

    assert await resolved(24) == (2, ["CVE-2025-1001", "CVE-2025-2001"])
    assert await resolved(72) == (3, ["CVE-2025-1001", "CVE-2025-1002", "CVE-2025-2001"])
    assert await resolved(24, team="windows") == (1, ["CVE-2025-2001"])
    # By software and in the export alike; among the open findings there is none.
    day = {"resolved_since": (utcnow() - timedelta(hours=24)).isoformat()}
    grouped = (await client.get("/api/sites/bga/findings/by-software", params={"status": "resolved", **day})).json()
    assert sorted(g["findings"] for g in grouped["items"]) == [1, 1]
    exported = (await client.get("/api/sites/bga/findings/export.csv", params={"status": "resolved", **day})).text
    assert ("CVE-2025-1001" in exported, "CVE-2025-1002" in exported) == (True, False)
    assert (await client.get("/api/sites/bga/findings", params=day)).json()["total"] == 0
    # A time without its zone is none.
    naive = {"status": "resolved", "resolved_since": "2026-12-03T06:00:00"}
    assert (await client.get("/api/sites/bga/findings", params=naive)).status_code == 422


async def test_a_fix_named_now_is_news_a_detection_by_rapid7_the_radars_alone(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    found = await two_teams(sessionmaker)  # matched: the baseline
    async with sessionmaker() as db:  # a CVE of Widget whose record names no fix yet
        published = utcnow() - timedelta(days=400)
        db.add(Vulnerability(id="CVE-2025-3001", state="published", cvss_score=9.8, published_at=published))
        await db.flush()
        no_fix = [{"status": "affected", "scheme": "generic", "last_affected": "1.5"}]
        db.add(
            VulnAffected(
                vuln_id="CVE-2025-3001",
                feed="cvelist",
                origin="cna",
                key_type="vp",
                key="acme:widget",
                vendor="Acme",
                product="Widget",
                ranges=no_fix,
                quality="range",
                platforms=[],
            )
        )
        await db.commit()
    await match_site(sessionmaker, found["site"])
    async with sessionmaker() as db:  # a day later the record names the fix; InsightVM finds CVE-2025-1001 on Linux's
        await db.execute(update(FindingEvent).values(at=FindingEvent.at - timedelta(days=1)))
        fixed = [{"status": "affected", "scheme": "generic", "fixed": "2.5"}]
        await db.execute(update(VulnAffected).where(VulnAffected.vuln_id == "CVE-2025-3001").values(ranges=fixed))
        linux = await db.scalar(select(Team.id).where(Team.slug == "linux"))
        assert linux is not None
        checks = ["acme-widget-cve-2025-1001"]
        detection = {"site_id": found["site"], "cve_id": "CVE-2025-1001", "rapid7_ids": checks, "machines": 3}
        db.add(Rapid7Detection(**detection, first_found=None, imported_at=utcnow()))
        db.add(Rapid7DetectionTeam(**detection, team_id=linux, first_found=None))
        await db.commit()
    await match_site(sessionmaker, found["site"])
    async with sessionmaker() as db:
        rows = await db.execute(
            select(Finding.vuln_id, FindingEvent.kind, FindingEvent.alerted_at.is_not(None)).join(
                Finding, Finding.id == FindingEvent.finding_id
            )
        )
        events = sorted(tuple(row) for row in rows)
        scope = Scope(found["site"], "bga", "BGA")
        today = await digest_report(db, scope, utcnow() - timedelta(hours=1), utcnow())
        two_days = await digest_report(db, scope, utcnow() - timedelta(days=2), utcnow())
    # A detection is never in a P1 mail: it is marked as alerted at once.
    expected = [("CVE-2025-1001", "detected", True), ("CVE-2025-3001", "fix", False), ("CVE-2025-3001", "new", False)]
    assert events == expected
    # The mails: the fix (an update can go out now), not the detection (the radar named the finding before);
    # and a fix does not hide that a finding is new.
    assert [(item.vuln_id, item.kind) for item in today.items] == [("CVE-2025-3001", "fix")]
    assert [(item.vuln_id, item.kind) for item in two_days.items] == [("CVE-2025-3001", "new")]

    async with sessionmaker() as db:
        db.add(NucleiTemplate(cve_id="CVE-2025-1001", name="Widget RCE", severity="critical", path="http/cves/x.yaml"))
        await db.commit()
    await sign_in_as(client, sessionmaker, settings, name="ana", site_roles={"bga": "analyst"})
    radar = (await client.get("/api/sites/bga/radar")).json()
    assert (radar["fix"], radar["detected"], radar["exploit"]) == (1, 1, 1)
    (widget,) = radar["entries"]
    changes = {(f["vuln_id"], f["kind"], f["exploit"]) for f in widget["findings"]}
    assert changes == {("CVE-2025-1001", "detected", True), ("CVE-2025-3001", "fix", False)}


async def test_the_packages_of_an_ubuntu_source_package_are_one_entry(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    site = await create_site(sessionmaker, "bga")
    await add_software(sessionmaker, site, [("Ubuntu", "gcc-arm-none-eabi", "15:10.3-2021.07-4", U22)])
    await load_distro_feeds(sessionmaker, settings)
    await match_site(sessionmaker, site)  # the baseline (no findings: its CVE is low and has no fix)
    packages = ("openssh-client", "openssh-sftp-server")  # one source package, openssh
    openssh = [("Ubuntu", package, "1:8.9p1-3ubuntu0.6", U22) for package in packages]
    await add_software(sessionmaker, site, openssh, exposure="internet-facing")
    await add_software(sessionmaker, site, [("Ubuntu", "vim-common", "2:8.2.3995-1ubuntu2.20", U22)])
    async with sessionmaker() as db:
        db.add(KevEntry(cve_id="CVE-2024-6387", vendor="OpenBSD", product="OpenSSH"))
        await db.commit()
    await match_site(sessionmaker, site)

    await sign_in_as(client, sessionmaker, settings, name="ana", site_roles={"bga": "analyst"})
    radar = (await client.get("/api/sites/bga/radar")).json()
    assert (radar["p1"], radar["no_fix"]) == (2, 1)  # the totals count findings: one on each package
    assert radar["exposed"] == 2  # the openssh packages are internet-facing, vim is internal
    entry, vim = radar["entries"]
    software = entry["software"]
    assert (entry["source"], entry["packages"], entry["p1"]) == ("ubuntu:22.04/src:openssh", 2, 1)
    assert (software["id"], software["product"], software["exposure"]) == (None, "openssh", "internet-facing")
    assert [(f["vuln_id"], f["no_fix"], f["exposed"]) for f in entry["findings"]] == [("CVE-2024-6387", False, True)]
    # Ubuntu has no fix for vim's CVE yet: news all the same, marked so.
    assert (vim["software"]["product"], vim["no_fix"]) == ("vim-common", True)
    assert [(finding["vuln_id"], finding["no_fix"]) for finding in vim["findings"]] == [("CVE-2025-1111", True)]
    # Its link shows the findings of all its packages.
    found = (await client.get("/api/sites/bga/findings", params={"source": entry["source"]})).json()
    assert sorted(finding["software"]["product"] for finding in found["items"]) == list(packages)
    assert (await client.get("/api/sites/bga/findings", params={"source": "openssh"})).status_code == 422


async def test_a_raise_by_new_exposures_of_the_asset_groups_alone_is_no_news(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    found = await two_teams(sessionmaker)  # CVE-2025-1002 (Widget) and CVE-2025-2001 (Gadget) are P4
    async with sessionmaker() as db:  # public exploits for both, attackable over the network: P2, news
        for cve_id in ("CVE-2025-1002", "CVE-2025-2001"):
            db.add(NucleiTemplate(cve_id=cve_id, name="RCE", severity="high", path=f"http/cves/{cve_id}.yaml"))
        await db.execute(update(Vulnerability).values(attack_vector="NETWORK"))
        await db.commit()
    await match_site(sessionmaker, found["site"])
    # Both in the DMZ now: Widget moved by new exposures of its asset groups, Gadget's machine went there.
    async with sessionmaker() as db:
        await db.execute(update(Software).values(exposure="dmz"))
        await db.execute(update(Software).where(Software.product == "Widget").values(changed_at=utcnow()))
        await db.commit()
    await match_site(sessionmaker, found["site"])
    async with sessionmaker() as db:
        priorities = {cve: priority for cve, priority in await db.execute(select(Finding.vuln_id, Finding.priority))}
        rows = await db.execute(
            select(Finding.vuln_id, FindingEvent.kind, FindingEvent.priority).join(
                Finding, Finding.id == FindingEvent.finding_id
            )
        )
        events = sorted(tuple(row) for row in rows)
    assert priorities == {"CVE-2025-1001": "P1", "CVE-2025-1002": "P1", "CVE-2025-2001": "P1"}
    assert events == [
        ("CVE-2025-1002", "raised", "P2"),
        ("CVE-2025-2001", "raised", "P1"),  # its machine went into the DMZ: news
        ("CVE-2025-2001", "raised", "P2"),
    ]

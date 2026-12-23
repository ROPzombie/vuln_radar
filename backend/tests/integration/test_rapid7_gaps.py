"""The CVEs InsightVM has no check for, over all sites: what the admins' list shows and exports."""

from __future__ import annotations

from collections.abc import Callable
from datetime import date
from typing import Any

import httpx
import pytest
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.api.routes.rapid7_gaps import software_name
from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.matching.engine import match_site
from bgk_vuln_radar.models import (
    AuditLog,
    KevEntry,
    Rapid7Detection,
    Rapid7Vulnerability,
    Rapid7VulnerabilityCve,
    Site,
    SourceState,
)
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.normalize.runner import normalizer_version
from bgk_vuln_radar.sources.rapid7_content import FEED
from findings_scenario import two_teams
from matching_scenario import add_software

from conftest import create_site, login, sign_in_as

pytestmark = pytest.mark.db

URL = "/api/rapid7/gaps"


async def two_sites(sessionmaker: async_sessionmaker[AsyncSession], *, content: bool = True) -> dict[str, Any]:
    """BGA as in ``two_teams`` (Widget with CVE-2025-1001, P2, and -1002; Gadget with -2001) and BGK with
    Gadget on two entries. InsightVM has a check for CVE-2025-1002 only; CVE-2025-2001 is in KEV."""
    found = await two_teams(sessionmaker)
    bgk = await create_site(sessionmaker, "bgk")
    await add_software(
        sessionmaker, bgk, [("Acme", "Gadget", "4.0", "Windows 11"), ("Acme", "Gadget", "4.1", "Windows 11")]
    )
    async with sessionmaker() as db:
        if content:
            done = {"normalized_through": 1, "normalizer_version": normalizer_version(FEED)}
            await db.execute(pg_insert(SourceState).values(name=FEED, **done))
        db.add(Rapid7Vulnerability(id="acme-widget-cve-2025-1002", title="Widget: a check", added=date(2025, 3, 1)))
        await db.flush()
        db.add(Rapid7VulnerabilityCve(cve_id="CVE-2025-1002", rapid7_id="acme-widget-cve-2025-1002"))
        db.add(KevEntry(cve_id="CVE-2025-2001", vendor="Acme", product="Gadget", date_added=utcnow().date()))
        await db.commit()
    for site in (found["site"], bgk):
        await match_site(sessionmaker, site)
    return {**found, "bgk": bgk}


def rows(listed: dict[str, Any]) -> list[tuple[str, str, list[tuple[str, int]]]]:
    return [(g["vuln_id"], g["priority"], [(s["site"], s["findings"]) for s in g["sites"]]) for g in listed["items"]]


async def test_one_row_per_cve_with_its_sites_the_most_urgent_first(
    client: httpx.AsyncClient, make_admin: Callable[..., object], sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    await two_sites(sessionmaker)
    await login(client, await make_admin())  # type: ignore[misc]

    listed = (await client.get(URL)).json()
    assert (listed["loaded"], listed["total"], listed["findings"]) == (True, 2, 4)
    # In KEV: P1, and first. The CVE InsightVM has a check for is not on the list.
    assert rows(listed) == [
        ("CVE-2025-2001", "P1", [("bga", 1), ("bgk", 2)]),
        ("CVE-2025-1001", "P2", [("bga", 1)]),
    ]
    gadget = listed["items"][0]
    assert (gadget["kev"], gadget["cvss_score"], gadget["confidence"]) == (True, 5.0, "confirmed")
    assert (gadget["software"], gadget["software_total"]) == (["Acme Gadget"], 1)
    assert (gadget["findings"], gadget["installations"]) == (3, 3)
    assert gadget["published"] is not None
    # What a site's rows add up to is what its findings page counts as "no Rapid7 check".
    for slug in ("bga", "bgk"):
        summary = (await client.get(f"/api/sites/{slug}/findings/summary")).json()
        counted = sum(s["findings"] for g in listed["items"] for s in g["sites"] if s["site"] == slug)
        assert counted == summary["no_check"] > 0
    # And a row's site leads to exactly its findings there (the page's link: the CVE, "no check").
    for site in gadget["sites"]:
        asked = {"q": gadget["vuln_id"], "rapid7": "no_check"}
        linked = (await client.get(f"/api/sites/{site['site']}/findings", params=asked)).json()
        assert linked["total"] == site["findings"]

    # Narrowed like the findings list; pages.
    assert rows((await client.get(URL, params={"priority": "P2"})).json()) == [("CVE-2025-1001", "P2", [("bga", 1)])]
    assert (await client.get(URL, params={"confidence": "possible"})).json()["total"] == 0
    second = (await client.get(URL, params={"limit": 1, "offset": 1})).json()
    assert (second["total"], [g["vuln_id"] for g in second["items"]]) == (2, ["CVE-2025-1001"])
    assert (await client.get(URL, params={"priority": "P9"})).status_code == 422


async def test_what_is_settled_detected_or_of_an_archived_site_is_no_gap(
    client: httpx.AsyncClient, make_admin: Callable[..., object], sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    found = await two_sites(sessionmaker)
    csrf = str((await login(client, await make_admin()))["csrf_token"])  # type: ignore[misc]

    settle = {"status": "not_affected", "reason": "not loaded", "finding_ids": [found["CVE-2025-1001"]]}
    done = await client.post("/api/sites/bga/findings/triage", json=settle, headers={"X-CSRF-Token": csrf})
    assert done.status_code == 200, done.text
    assert rows((await client.get(URL)).json()) == [("CVE-2025-2001", "P1", [("bga", 1), ("bgk", 2)])]

    async with sessionmaker() as db:  # InsightVM finds it at BGA after all: it can detect it there
        db.add(
            Rapid7Detection(
                site_id=found["site"],
                cve_id="CVE-2025-2001",
                rapid7_ids=["acme-gadget-cve-2025-2001"],
                machines=1,
                first_found=utcnow(),
                imported_at=utcnow(),
            )
        )
        await db.commit()
    await match_site(sessionmaker, found["site"])
    assert rows((await client.get(URL)).json()) == [("CVE-2025-2001", "P1", [("bgk", 2)])]

    async with sessionmaker() as db:
        await db.execute(update(Site).where(Site.id == found["bgk"]).values(archived=True))
        await db.commit()
    assert (await client.get(URL)).json()["total"] == 0


async def test_before_rapid7s_content_is_loaded_nothing_is_known_to_lack_a_check(
    client: httpx.AsyncClient, make_admin: Callable[..., object], sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    await two_sites(sessionmaker, content=False)
    await login(client, await make_admin())  # type: ignore[misc]
    listed = (await client.get(URL)).json()
    assert (listed["loaded"], listed["total"], listed["items"]) == (False, 0, [])


async def test_the_list_as_csv_and_for_admins_only(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    await two_sites(sessionmaker)
    await sign_in_as(client, sessionmaker, settings, name="ana", site_roles={"bga": "owner"})
    assert (await client.get(URL)).status_code == 403
    assert (await client.get(f"{URL}/export.csv")).status_code == 403

    await login(client, await make_admin())  # type: ignore[misc]
    exported = await client.get(f"{URL}/export.csv", params={"priority": "P1"})
    assert exported.headers["content-type"] == "text/csv; charset=utf-8"
    assert exported.headers["content-disposition"].startswith('attachment; filename="no-rapid7-check-')
    text = exported.content.decode("utf-8")
    assert text.startswith("﻿CVE;Priority;KEV;CVSS;EPSS;Published;Days since;Confidence;Title;Software;Sites;")
    (row,) = text.splitlines()[1:]
    cells = row.split(";")
    assert cells[:4] == ["CVE-2025-2001", "P1", "yes", "5"]
    assert cells[6].isdigit() and int(cells[6]) >= 400  # published 400 days ago
    assert cells[9:13] == ["Acme Gadget", "BGA (1), BGK (2)", "3", "3"]
    assert cells[13].endswith("/lookup?id=CVE-2025-2001")
    async with sessionmaker() as db:
        (entry,) = (await db.scalars(select(AuditLog).where(AuditLog.action == "rapid7.gaps_export"))).all()
    assert entry.details == {"filters": {"priority": "P1"}, "cves": 1}


def test_software_is_named_with_its_vendor_once() -> None:
    assert software_name("Ubiquiti Inc.", "UniFi OS") == "Ubiquiti Inc. UniFi OS"
    assert software_name("Adobe", "Adobe Acrobat") == "Adobe Acrobat"
    assert software_name("", "curl") == "curl"
    assert software_name("Acme", "") == "Acme"

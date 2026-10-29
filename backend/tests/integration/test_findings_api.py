"""The findings API: what each role sees, filters, order, detail, and "does it affect us?"."""

from __future__ import annotations

import csv
import io
import uuid
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.matching.engine import match_site
from bgk_vuln_radar.models import AuditLog, KevEntry, Vulnerability
from matching_scenario import OL9, SOFTWARE, U22, add_software, load_distro_feeds

from conftest import create_site, create_team, login, sign_in_as

pytestmark = pytest.mark.db


async def two_sites(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings) -> dict[str, uuid.UUID]:
    """bgk: the Linux team owns the Ubuntu software, the Oracle machine belongs to nobody; bga: one package."""
    bgk, bga = await create_site(sessionmaker, "bgk"), await create_site(sessionmaker, "bga")
    linux = await create_team(sessionmaker, bgk, "linux")
    await create_team(sessionmaker, bgk, "windows")
    ubuntu = [entry for entry in SOFTWARE if entry[3] == U22]
    await add_software(sessionmaker, bgk, ubuntu, team_id=linux, exposure="internet-facing")
    await add_software(sessionmaker, bgk, [entry for entry in SOFTWARE if entry[3] == OL9])
    await add_software(sessionmaker, bga, SOFTWARE[:1])
    await load_distro_feeds(sessionmaker, settings)
    async with sessionmaker() as db:
        db.add(KevEntry(cve_id="CVE-2024-6387", vendor="OpenBSD", product="OpenSSH"))
        await db.commit()
    for site in (bgk, bga):
        await match_site(sessionmaker, site)
    return {"bgk": bgk, "bga": bga}


async def items(client: httpx.AsyncClient, url: str, **params: Any) -> list[dict[str, Any]]:
    response = await client.get(url, params=params)
    assert response.status_code == 200, response.text
    return list(response.json()["items"])


async def test_admins_see_every_finding_most_urgent_first(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    await two_sites(sessionmaker, settings)
    await login(client, await make_admin())  # type: ignore[misc]
    found = await items(client, "/api/sites/bgk/findings")
    assert [(f["priority"], f["software"]["product"], f["vuln_id"]) for f in found] == [
        ("P1", "openssh-client", "CVE-2024-6387"),  # in KEV; within a priority internet-facing comes first
        ("P1", "openssh-clients", "CVE-2024-6387"),
        ("P4", "vim-common", "CVE-2025-1111"),
        ("P4", "linux-image-5.15.0-100-generic", "CVE-2024-38618"),
        ("P4", "kernel-uek-core", "CVE-2026-1002"),
        ("P4", "kernel-uek-core", "CVE-2026-1001"),
    ]
    first = found[0]
    assert first["kev"] and first["fixed"] == "1:8.9p1-3ubuntu0.10"
    assert first["source"] == "Ubuntu (OVAL), USN-6859-1"
    assert first["software"]["teams"] == [{"slug": "linux", "name": "Linux", "installations": 1}]
    assert first["software"]["exposure"] == "internet-facing"

    summary = (await client.get("/api/sites/bgk/findings/summary")).json()
    assert {k: summary[k] for k in ("open", "p1", "p4", "kev", "confirmed", "probable")} == {
        "open": 6,
        "p1": 2,
        "p4": 4,
        "kev": 2,
        "confirmed": 5,
        "probable": 1,
    }
    assert summary["matched_at"]

    detail = (await client.get(f"/api/sites/bgk/findings/{first['id']}")).json()
    assert detail["evidence"][0]["feed_title"] == "Ubuntu (OVAL)"
    assert detail["evidence"][0]["key"] == "ubuntu:22.04/src:openssh"
    assert detail["description"] == ""  # a placeholder until the CVE list delivers the record


async def test_filters(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    await two_sites(sessionmaker, settings)
    await login(client, await make_admin())  # type: ignore[misc]
    url = "/api/sites/bgk/findings"
    assert len(await items(client, url, priority="P1")) == 2
    assert len(await items(client, url, kev="true")) == 2
    assert len(await items(client, url, kev="false")) == 4
    assert [f["vuln_id"] for f in await items(client, url, confidence="probable")] == ["CVE-2025-1111"]
    assert len(await items(client, url, q="uek")) == 2
    assert len(await items(client, url, q="cve-2024-38618")) == 1
    assert len(await items(client, url, team="linux")) == 3
    assert await items(client, url, team="windows") == []
    assert len(await items(client, url, exposure="internet-facing")) == 3
    assert len(await items(client, url, platform=OL9)) == 3
    assert await items(client, url, status="resolved") == []
    assert [f["vuln_id"] for f in await items(client, url, fix="none")] == ["CVE-2025-1111"]  # Ubuntu has none yet
    assert len(await items(client, url, fix="available")) == 5
    assert (await client.get(url, params={"team": "nope"})).status_code == 404
    assert (await client.get(url, params={"priority": "P9"})).status_code == 422


async def test_team_members_see_their_teams_findings_only(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    sites = await two_sites(sessionmaker, settings)
    await sign_in_as(client, sessionmaker, settings, name="linux-analyst", team_roles={"bgk/linux": "analyst"})
    found = await items(client, "/api/sites/bgk/findings")
    assert {f["software"]["product"] for f in found} == {
        "openssh-client",
        "vim-common",
        "linux-image-5.15.0-100-generic",
    }
    summary = (await client.get("/api/sites/bgk/findings/summary")).json()
    assert summary["open"] == 3
    # The Oracle machine belongs to no team: its findings are for the whole site's roles.
    hidden = await items(client, "/api/sites/bgk/findings", q="uek")
    assert hidden == []
    assert (await client.get("/api/sites/bga/findings")).status_code == 404
    other = await match_site(sessionmaker, sites["bga"])
    assert other.findings == 1


async def test_a_finding_of_another_site_or_team_is_not_found(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    await two_sites(sessionmaker, settings)
    await login(client, await make_admin())  # type: ignore[misc]
    bga_finding = (await items(client, "/api/sites/bga/findings"))[0]["id"]
    uek = (await items(client, "/api/sites/bgk/findings", q="uek"))[0]["id"]
    assert (await client.get(f"/api/sites/bgk/findings/{bga_finding}")).status_code == 404
    await sign_in_as(client, sessionmaker, settings, name="linux-viewer", team_roles={"bgk/linux": "viewer"})
    assert (await client.get(f"/api/sites/bgk/findings/{uek}")).status_code == 404


async def test_does_it_affect_us(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    await two_sites(sessionmaker, settings)
    await login(client, await make_admin())  # type: ignore[misc]
    everywhere = (await client.get("/api/vulnerabilities/cve-2024-6387/findings")).json()
    assert sorted((f["site_slug"], f["software"]["product"]) for f in everywhere) == [
        ("bga", "openssh-client"),
        ("bgk", "openssh-client"),
        ("bgk", "openssh-clients"),
    ]
    await sign_in_as(client, sessionmaker, settings, name="bga-viewer", site_roles={"bga": "viewer"})
    assert [f["site_slug"] for f in (await client.get("/api/vulnerabilities/CVE-2024-6387/findings")).json()] == ["bga"]
    await sign_in_as(client, sessionmaker, settings, name="linux-viewer", team_roles={"bgk/linux": "viewer"})
    mine = (await client.get("/api/vulnerabilities/CVE-2024-6387/findings")).json()
    assert [(f["site_slug"], f["software"]["product"]) for f in mine] == [("bgk", "openssh-client")]
    await sign_in_as(client, sessionmaker, settings, name="nobody")
    assert (await client.get("/api/vulnerabilities/CVE-2024-6387/findings")).json() == []


async def test_findings_export_as_csv_for_excel_in_german(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    await two_sites(sessionmaker, settings)
    async with sessionmaker() as db:  # a title from the data that a spreadsheet would take for a formula
        evil = '=HYPERLINK("https://evil.example")'
        await db.execute(
            update(Vulnerability).where(Vulnerability.id == "CVE-2025-1111").values(title=evil, cvss_score=7.5)
        )
        await db.commit()
    await login(client, await make_admin())  # type: ignore[misc]
    response = await client.get("/api/sites/bgk/findings/export.csv")
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/csv")
    assert response.headers["content-disposition"].startswith('attachment; filename="findings-bgk-')
    text = response.content.decode("utf-8")
    assert text.startswith("\ufeffPriority;Why;CVE;Title;")
    header, *rows = list(csv.reader(io.StringIO(text.removeprefix("\ufeff")), delimiter=";"))
    found = [dict(zip(header, row, strict=True)) for row in rows]
    # Most urgent first, as the list.
    assert [(f["Priority"], f["Product"], f["CVE"]) for f in found] == [
        ("P1", "openssh-client", "CVE-2024-6387"),
        ("P1", "openssh-clients", "CVE-2024-6387"),
        ("P4", "vim-common", "CVE-2025-1111"),
        ("P4", "linux-image-5.15.0-100-generic", "CVE-2024-38618"),
        ("P4", "kernel-uek-core", "CVE-2026-1002"),
        ("P4", "kernel-uek-core", "CVE-2026-1001"),
    ]
    openssh, vim = found[0], found[2]
    assert (openssh["KEV"], openssh["Fixed in"], openssh["Exposure"], openssh["Teams"]) == (
        "yes",
        "1:8.9p1-3ubuntu0.10",
        "internet-facing",
        "Linux",
    )
    assert (vim["Title"], vim["CVSS"], vim["KEV"]) == ("'" + evil, "7,5", "no")
    assert vim["Link"].startswith(f"{settings.public_url}/findings?site=bgk&finding=")
    # The filters of the list apply.
    p1 = await client.get("/api/sites/bgk/findings/export.csv", params={"priority": "P1"})
    assert p1.text.count("\r\n") == 3  # the headings and two findings
    async with sessionmaker() as db:
        exports = (await db.scalars(select(AuditLog).where(AuditLog.action == "findings.export"))).all()
    assert [entry.details["findings"] for entry in exports] == [6, 2]

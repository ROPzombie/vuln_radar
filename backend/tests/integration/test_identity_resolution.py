"""Identity resolution against the database: names to products, rules, the review queue and its API."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.identity.index import ensure_product_names, rebuild_product_names
from bgk_vuln_radar.identity.resolve import IDENTITY_VERSION
from bgk_vuln_radar.identity.review import refresh_review
from bgk_vuln_radar.matching.engine import IGNORED, MICROSOFT_OUT_OF_WINDOW, match_site
from bgk_vuln_radar.models import (
    AuditLog,
    Finding,
    IdentityGap,
    IdentityReview,
    MappingRule,
    ProductName,
    Rapid7Detection,
    Rapid7DetectionTeam,
    SiteMatch,
    VulnAffected,
    Vulnerability,
)
from bgk_vuln_radar.models.base import utcnow
from matching_scenario import add_software

from conftest import create_site, create_team, login, sign_in_as

pytestmark = pytest.mark.db

WIN = "Microsoft Windows 11"
#: (CVE, days since publication, key type, key, vendor, product, ranges, quality, platforms)
STATEMENTS: list[tuple[str, int, str, str, str, str, list[dict[str, str]], str, list[str]]] = [
    (
        "CVE-2026-5001",
        5,
        "vp",
        "adobe:acrobat reader",
        "Adobe",
        "Acrobat Reader",
        [{"status": "affected", "scheme": "generic", "last_affected": "26.001.21600"}],
        "range",
        [],
    ),
    # Office for Mac: Microsoft's CPE office_365 on macOS, with Mac builds.
    (
        "CVE-2026-5002",
        5,
        "cpe",
        "microsoft:office_365",
        "microsoft",
        "office_365",
        [{"status": "affected", "scheme": "generic", "introduced": "1.0.0", "fixed": "16.114.26101123"}],
        "range",
        ["macos"],
    ),
    (
        "CVE-2026-5003",
        5,
        "cpe",
        "microsoft:365_apps",
        "microsoft",
        "365_apps",
        [{"status": "affected", "scheme": "generic", "introduced": "16.0.1", "fixed": "16.0.20326.20138"}],
        "range",
        [],
    ),
    (
        "CVE-2026-5004",
        5,
        "vp",
        "python software foundation:cpython",
        "Python Software Foundation",
        "CPython",
        [
            {"status": "affected", "scheme": "generic", "introduced": "3.14.0", "fixed": "3.14.4"},
            # The installer's 3.11.150.0 would lie beyond this fix; the name's 3.11.0 does not.
            {"status": "affected", "scheme": "generic", "introduced": "3.11.0", "fixed": "3.11.15"},
        ],
        "range",
        [],
    ),
    (
        "CVE-2026-5005",
        5,
        "vp",
        ":google docs offline",
        "n/a",
        "Google Docs Offline",
        [{"status": "affected", "scheme": "generic"}],
        "all",
        [],
    ),
    # Intel's way: no vendor, the vendor in the product.
    (
        "CVE-2026-5006",
        5,
        "vp",
        ":intel(r) management engine",
        "n/a",
        "Intel(R) Management Engine",
        [{"status": "affected", "scheme": "generic", "fixed": "2350.0"}],
        "range",
        [],
    ),
    # Records that name Intel as the vendor make "intel" a known vendor.
    (
        "CVE-2026-5009",
        400,
        "vp",
        "intel corporation:intel graphics driver",
        "Intel Corporation",
        "Intel Graphics Driver",
        [{"status": "affected", "scheme": "generic", "fixed": "31.0"}],
        "range",
        [],
    ),
    # Microsoft names no fixed build: counts for 60 days.
    ("CVE-2026-5007", 10, "cpe", "microsoft:365_apps", "microsoft", "365_apps", [], "unparseable", []),
    ("CVE-2026-5008", 200, "cpe", "microsoft:365_apps", "microsoft", "365_apps", [], "unparseable", []),
]

#: Parts Python's installer lists besides the interpreter's bundle entry.
PYTHON_PARTS = [
    ("Python Software Foundation", "Python 3.11.0 Core Interpreter (64-bit)", "3.11.150.0", WIN),
    ("Python Software Foundation", "Python 3.11.0 pip Bootstrap (64-bit)", "3.11.150.0", WIN),
]
SOFTWARE = [
    ("Adobe", "Adobe Acrobat Reader - Deutsch", "26.001.21563", WIN),
    ("Microsoft", "Office 365", "16.0.20026.20166", WIN),
    ("Python Software Foundation", "Python 3.14.3 (64-bit)", "3.14.3150.0", WIN),
    ("", "Google Docs Offline", "1.106.1", WIN),
    ("Intel Corporation", "Intel(R) Management Engine Components", "2340.5.10.0", WIN),
]


async def load_statements(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    now = utcnow()
    async with sessionmaker() as db:
        for cve in sorted({item[0] for item in STATEMENTS}):
            days = next(item[1] for item in STATEMENTS if item[0] == cve)
            db.add(Vulnerability(id=cve, state="published", cvss_score=7.8, published_at=now - timedelta(days=days)))
        await db.flush()
        for cve, _, key_type, key, vendor, product, ranges, quality, platforms in STATEMENTS:
            db.add(
                VulnAffected(
                    vuln_id=cve,
                    feed="cvelist",
                    origin="cna",
                    key_type=key_type,
                    key=key,
                    vendor=vendor,
                    product=product,
                    ranges=ranges,
                    quality=quality,
                    platforms=platforms,
                )
            )
        await db.commit()
    await rebuild_product_names(sessionmaker)


async def findings(sessionmaker: async_sessionmaker[AsyncSession], site: uuid.UUID) -> dict[tuple[str, str], Finding]:
    async with sessionmaker() as db:
        rows = (await db.scalars(select(Finding).where(Finding.site_id == site))).all()
    return {(f.product, f.vuln_id): f for f in rows}


async def test_software_is_identified_by_its_canonical_name(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    await load_statements(sessionmaker)
    site = await create_site(sessionmaker, "bga")
    await add_software(sessionmaker, site, [*SOFTWARE, *PYTHON_PARTS])
    await match_site(sessionmaker, site)
    found = await findings(sessionmaker, site)
    assert {pair for pair, f in found.items() if f.status != "resolved"} == {
        ("Adobe Acrobat Reader - Deutsch", "CVE-2026-5001"),  # by name: "Acrobat Reader"
        ("Office 365", "CVE-2026-5003"),  # the alias list: Microsoft 365 Apps, not Office for Mac
        ("Office 365", "CVE-2026-5007"),  # no fixed build named, within 60 days: probable
        ("Python 3.14.3 (64-bit)", "CVE-2026-5004"),  # the alias list, compared as 3.14.3
        ("Python 3.11.0 Core Interpreter (64-bit)", "CVE-2026-5004"),  # its pattern, compared as 3.11.0
        # Not: Google Docs Offline (no vendor), Intel ME Components (no product of that name),
        # CVE-2026-5008 (no fixed build, older than 60 days), CVE-2026-5002 (Office for Mac),
        # Python's pip Bootstrap (a part of the installation, not matched by itself).
    }
    core = found[("Python 3.11.0 Core Interpreter (64-bit)", "CVE-2026-5004")]
    assert core.evidence[0]["installed"] == "3.11.0"
    python = found[("Python 3.14.3 (64-bit)", "CVE-2026-5004")]
    assert (python.verdict, python.confidence, python.version) == ("affected", "confirmed", "3.14.3150.0")
    assert python.evidence[0]["installed"] == "3.14.3" and python.evidence[0]["via"] == "alias"
    reader = found[("Adobe Acrobat Reader - Deutsch", "CVE-2026-5001")]
    assert reader.evidence[0]["key"] == "adobe:acrobat reader" and "via" not in reader.evidence[0]
    office = found[("Office 365", "CVE-2026-5007")]
    assert (office.verdict, office.confidence) == ("unknown", "probable")

    # The vendorless Intel record is indexed under the vendor its product names.
    async with sessionmaker() as db:
        intel = await db.scalar(select(ProductName).where(ProductName.key == ":intel(r) management engine"))
    assert intel is not None and (intel.vendor, intel.product) == ("intel", "management engine")

    # Two months on, the open Microsoft verdict leaves the window.
    async with sessionmaker() as db:
        await db.execute(
            update(Vulnerability)
            .where(Vulnerability.id == "CVE-2026-5007")
            .values(published_at=utcnow() - timedelta(days=61))
        )
        await db.commit()
    await match_site(sessionmaker, site)
    aged = (await findings(sessionmaker, site))[("Office 365", "CVE-2026-5007")]
    assert (aged.status, aged.status_reason) == ("resolved", MICROSOFT_OUT_OF_WINDOW)


async def test_one_entry_of_a_product_and_version_keeps_the_findings(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await load_statements(sessionmaker)
    site = await create_site(sessionmaker, "bga")
    python = "Python Software Foundation"
    await add_software(
        sessionmaker,
        site,
        [
            (python, "Python 3.14.3 (64-bit)", "3.14.3150.0", WIN),
            (python, "Python 3.14.3 Core Interpreter (64-bit)", "3.14.3150.0", WIN),
            (python, "Python 3.11.0 Core Interpreter (64-bit)", "3.11.150.0", WIN),  # its installation's only entry
        ],
    )
    await match_site(sessionmaker, site)
    assert set(await findings(sessionmaker, site)) == {
        ("Python 3.14.3 (64-bit)", "CVE-2026-5004"),
        ("Python 3.11.0 Core Interpreter (64-bit)", "CVE-2026-5004"),
    }


async def test_rules_map_and_ignore_names(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    await load_statements(sessionmaker)
    site = await create_site(sessionmaker, "bga")
    await add_software(sessionmaker, site, SOFTWARE)
    async with sessionmaker() as db:
        db.add_all(
            [
                MappingRule(
                    site_id=site,
                    vendor="intel",
                    product="management engine components",
                    action="map",
                    keys=["vp::intel(r) management engine"],
                ),
                MappingRule(site_id=site, vendor="adobe", product="acrobat reader", action="ignore", keys=[]),
            ]
        )
        await db.commit()
    await match_site(sessionmaker, site)
    found = await findings(sessionmaker, site)
    intel = found[("Intel(R) Management Engine Components", "CVE-2026-5006")]
    assert (intel.verdict, intel.evidence[0]["via"]) == ("affected", "rule")
    assert ("Adobe Acrobat Reader - Deutsch", "CVE-2026-5001") not in found

    # A rule that comes later resolves what the name had.
    async with sessionmaker() as db:
        await db.execute(text("DELETE FROM mapping_rule WHERE action = 'ignore'"))
        await db.commit()
    await match_site(sessionmaker, site)
    async with sessionmaker() as db:
        db.add(MappingRule(site_id=site, vendor="adobe", product="acrobat reader", action="ignore", keys=[]))
        await db.commit()
    await match_site(sessionmaker, site)
    reader = (await findings(sessionmaker, site))[("Adobe Acrobat Reader - Deutsch", "CVE-2026-5001")]
    assert (reader.status, reader.status_reason) == ("resolved", IGNORED)


async def test_newly_identified_software_is_no_news(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    await load_statements(sessionmaker)
    site = await create_site(sessionmaker, "bga")
    await add_software(sessionmaker, site, [("Adobe", "Acrobat Reader", "25.001.20844", WIN), *SOFTWARE])
    # The site's last matching was before identity resolution came.
    async with sessionmaker() as db:
        db.add(SiteMatch(site_id=site, matched_at=utcnow() - timedelta(hours=1), software=6, feeds=["cvelist"]))
        await db.commit()
    await match_site(sessionmaker, site)
    found = await findings(sessionmaker, site)
    assert not found[("Acrobat Reader", "CVE-2026-5001")].is_baseline  # the plain key found it as well: news
    assert found[("Adobe Acrobat Reader - Deutsch", "CVE-2026-5001")].is_baseline  # identified only now
    assert found[("Office 365", "CVE-2026-5003")].is_baseline

    # A rule made since the last matching brings no news either.
    async with sessionmaker() as db:
        db.add(
            MappingRule(
                site_id=site,
                vendor="intel",
                product="management engine components",
                action="map",
                keys=["vp::intel(r) management engine"],
            )
        )
        await db.commit()
    await match_site(sessionmaker, site)
    assert (await findings(sessionmaker, site))[("Intel(R) Management Engine Components", "CVE-2026-5006")].is_baseline


async def detected_scenario(sessionmaker: async_sessionmaker[AsyncSession]) -> tuple[uuid.UUID, uuid.UUID]:
    """bga: the Windows team owns the Intel software; InsightVM finds CVE-2026-5006 on its machines."""
    await load_statements(sessionmaker)
    site = await create_site(sessionmaker, "bga")
    windows = await create_team(sessionmaker, site, "windows")
    await create_team(sessionmaker, site, "linux")
    await add_software(sessionmaker, site, SOFTWARE[4:], team_id=windows)
    await add_software(sessionmaker, site, SOFTWARE[:4])
    async with sessionmaker() as db:
        now = utcnow()
        db.add(
            Rapid7Detection(
                site_id=site, cve_id="CVE-2026-5006", rapid7_ids=["intel-sa-01"], machines=84, imported_at=now
            )
        )
        await db.flush()
        db.add(
            Rapid7DetectionTeam(
                site_id=site, cve_id="CVE-2026-5006", team_id=windows, rapid7_ids=["intel-sa-01"], machines=80
            )
        )
        await db.commit()
    await match_site(sessionmaker, site)
    await refresh_review(sessionmaker, site)
    return site, windows


async def test_the_review_queue(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    site, windows = await detected_scenario(sessionmaker)
    async with sessionmaker() as db:
        unmapped = {(r.vendor, r.product): r for r in await db.scalars(select(IdentityReview))}
        gaps = {(g.vendor, g.product): g for g in await db.scalars(select(IdentityGap))}
    assert set(unmapped) == {("intel", "management engine components"), ("", "google docs offline")}
    intel = unmapped[("intel", "management engine components")]
    assert (intel.entries, intel.teams) == (1, [windows])
    # InsightVM finds CVE-2026-5006; the radar has no finding: the Intel product is a gap.
    gap = gaps[("intel", "management engine")]
    assert (gap.cves, gap.machines, gap.examples, gap.teams) == (1, 84, ["CVE-2026-5006"], [windows])
    assert gap.keys == ["vp::intel(r) management engine"]

    # Mapped, the name leaves the queue and the CVE becomes a finding.
    async with sessionmaker() as db:
        db.add(
            MappingRule(
                site_id=site, vendor="intel", product="management engine components", action="map", keys=gap.keys
            )
        )
        await db.commit()
    await match_site(sessionmaker, site)
    assert await refresh_review(sessionmaker, site) == (1, 0)


async def post_rule(client: httpx.AsyncClient, csrf: str, **body: Any) -> httpx.Response:
    return await client.post("/api/sites/bga/identity/rules", json=body, headers={"X-CSRF-Token": csrf})


INTEL_RULE = {
    "vendor": "Intel Corporation",
    "product": "Intel(R) Management Engine Components",
    "action": "map",
    "keys": ["vp::intel(r) management engine"],
}


async def test_who_sees_and_decides(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    site, _ = await detected_scenario(sessionmaker)

    csrf = await sign_in_as(client, sessionmaker, settings, name="viewer", site_roles={"bga": "viewer"})
    page = (await client.get("/api/sites/bga/identity/unmapped")).json()
    assert page["total"] == 2 and not any(item["can_decide"] for item in page["items"])
    assert (await post_rule(client, csrf, **INTEL_RULE)).status_code == 403

    # Team members see their teams' names and gaps, and analysts among them decide about those.
    csrf = await sign_in_as(client, sessionmaker, settings, name="linux", team_roles={"bga/linux": "analyst"})
    assert (await client.get("/api/sites/bga/identity/unmapped")).json()["total"] == 0
    assert (await client.get("/api/sites/bga/identity/gaps")).json() == []
    assert (await post_rule(client, csrf, **INTEL_RULE)).status_code == 403
    csrf = await sign_in_as(client, sessionmaker, settings, name="win", team_roles={"bga/windows": "analyst"})
    page = (await client.get("/api/sites/bga/identity/unmapped")).json()
    assert [(item["shown_product"], item["can_decide"]) for item in page["items"]] == [
        ("Intel(R) Management Engine Components", True)
    ]
    assert [gap["product"] for gap in (await client.get("/api/sites/bga/identity/gaps")).json()] == [
        "management engine"
    ]
    ignore = {"vendor": "", "product": "Google Docs Offline", "action": "ignore"}
    assert (await post_rule(client, csrf, **ignore)).status_code == 403  # no team owns it
    created = await post_rule(client, csrf, **INTEL_RULE)
    assert created.status_code == 201, created.text
    rule = created.json()
    assert (rule["vendor"], rule["product"], rule["created_by"]) == ("intel", "management engine components", "win")
    assert [r["id"] for r in (await client.get("/api/sites/bga/identity/rules")).json()] == [rule["id"]]

    # The site's matching follows at once.
    async with sessionmaker() as db:
        jobs = (await db.execute(text("SELECT task_name, args FROM procrastinate_jobs"))).all()
        entries = (await db.scalars(select(AuditLog.action).where(AuditLog.action.like("identity.%")))).all()
    assert [tuple(job) for job in jobs] == [("radar.match", {"site": str(site)})]
    assert entries == ["identity.rule"]

    removed = await client.delete(f"/api/sites/bga/identity/rules/{rule['id']}", headers={"X-CSRF-Token": csrf})
    assert removed.status_code == 204
    assert (await client.get("/api/sites/bga/identity/rules")).json() == []


async def test_rules_need_known_products_and_replace_each_other(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await detected_scenario(sessionmaker)
    info = await login(client, await make_admin())  # type: ignore[misc]
    csrf = str(info["csrf_token"])
    unknown = await post_rule(client, csrf, **{**INTEL_RULE, "keys": ["vp:acme:nothing"]})
    assert unknown.status_code == 422 and "no product is known" in unknown.text
    assert (await post_rule(client, csrf, **{**INTEL_RULE, "keys": []})).status_code == 422
    first = (await post_rule(client, csrf, **INTEL_RULE)).json()
    second = (await post_rule(client, csrf, **{**INTEL_RULE, "action": "ignore", "keys": []})).json()
    assert first["id"] == second["id"] and second["action"] == "ignore"
    async with sessionmaker() as db:
        assert len((await db.scalars(select(MappingRule))).all()) == 1

    found = (await client.get("/api/identity/products", params={"q": "management engine"})).json()
    assert found[0]["vendor"] == "intel" and found[0]["keys"] == ["vp::intel(r) management engine"]


async def test_a_watched_product_name_matches_once_a_cve_names_it(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await load_statements(sessionmaker)
    site = await create_site(sessionmaker, "bga")
    agent = ("Citrix Systems, Inc.", "Citrix Workspace Environment Management Agent", "2407.1.0.1", WIN)
    await add_software(sessionmaker, site, [agent])
    info = await login(client, await make_admin())  # type: ignore[misc]
    csrf = str(info["csrf_token"])
    body = {"vendor": agent[0], "product": agent[1], "action": "map"}
    nameless = await post_rule(client, csrf, **body, keys=["name::Workspace Environment Management"])
    assert nameless.status_code == 422 and "needs a vendor" in nameless.text
    created = await post_rule(client, csrf, **body, keys=["name:Citrix:Citrix Workspace Environment Management"])
    assert created.status_code == 201, created.text
    assert created.json()["keys"] == ["name:citrix:workspace environment management"]

    await match_site(sessionmaker, site)
    assert await findings(sessionmaker, site) == {}  # no CVE names the product yet
    assert await refresh_review(sessionmaker, site) == (0, 0)  # and the name is off the list

    async with sessionmaker() as db:
        db.add(Vulnerability(id="CVE-2026-6001", state="published", cvss_score=7.8, published_at=utcnow()))
        await db.flush()
        db.add(
            VulnAffected(
                vuln_id="CVE-2026-6001",
                feed="cvelist",
                origin="cna",
                key_type="vp",
                key="citrix:workspace environment management",
                vendor="Citrix",
                product="Workspace Environment Management",
                ranges=[{"status": "affected", "scheme": "generic", "fixed": "2411"}],
                quality="range",
                platforms=[],
            )
        )
        await db.commit()
    await rebuild_product_names(sessionmaker)
    await match_site(sessionmaker, site)
    wem = (await findings(sessionmaker, site))[("Citrix Workspace Environment Management Agent", "CVE-2026-6001")]
    assert (wem.verdict, wem.evidence[0]["via"]) == ("affected", "rule")


async def test_the_index_is_built_when_missing(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    await load_statements(sessionmaker)
    async with sessionmaker() as db:
        await db.execute(text("DELETE FROM product_name"))
        await db.commit()
    await ensure_product_names(sessionmaker, IDENTITY_VERSION)
    async with sessionmaker() as db:
        assert await db.scalar(select(ProductName.key).limit(1)) is not None


async def test_rebuilds_at_the_same_time_wait_for_each_other(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    """2026-10-26: the CVE list's normalisation and a matching rebuilt the index at the same moment."""
    await load_statements(sessionmaker)
    counts = await asyncio.gather(*(rebuild_product_names(sessionmaker) for _ in range(3)))
    async with sessionmaker() as db:
        stored = await db.scalar(select(func.count()).select_from(ProductName))
    assert counts[0] == counts[1] == counts[2] == stored


async def test_the_index_is_rebuilt_after_a_change_of_naming(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    await load_statements(sessionmaker)
    site = await create_site(sessionmaker, "bga")
    async with sessionmaker() as db:
        db.add(SiteMatch(site_id=site, identity=IDENTITY_VERSION - 1, feeds=[]))
        await db.execute(text("DELETE FROM product_name WHERE vendor = 'adobe'"))
        await db.commit()
    await ensure_product_names(sessionmaker, IDENTITY_VERSION)  # matched with older names: rebuilt
    async with sessionmaker() as db:
        assert await db.scalar(select(ProductName.key).where(ProductName.vendor == "adobe").limit(1))
        await db.execute(text("DELETE FROM product_name WHERE vendor = 'adobe'"))
        await db.execute(update(SiteMatch).values(identity=IDENTITY_VERSION))
        await db.commit()
    await ensure_product_names(sessionmaker, IDENTITY_VERSION)  # current: left as it is
    async with sessionmaker() as db:
        assert await db.scalar(select(ProductName.key).where(ProductName.vendor == "adobe").limit(1)) is None


async def test_new_products_are_added_between_full_rebuilds(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    """After a normalisation, the products its records name and the table lacks are added at once; the full
    rebuild (exact counts, shown names) runs at most every few hours."""
    from datetime import timedelta

    from bgk_vuln_radar.identity import index
    from bgk_vuln_radar.identity.index import add_product_names, maintain_product_names, rebuild_product_names
    from bgk_vuln_radar.models import ProductName, RawRecord
    from bgk_vuln_radar.models.base import utcnow
    from findings_scenario import cve

    async def names() -> dict[tuple[str, str], int]:
        async with sessionmaker() as db:
            return {(p.vendor, p.product): p.cves for p in await db.scalars(select(ProductName))}

    await cve(sessionmaker, "CVE-2026-7001", "Widget", "2.0", 7.0)
    assert await rebuild_product_names(sessionmaker) == 1
    # A new CVE names a product the table does not know; its record was just fetched.
    await cve(sessionmaker, "CVE-2026-7002", "Gadget", "1.5", 7.0)
    async with sessionmaker() as db:
        db.add(RawRecord(source="cvelist", source_id="CVE-2026-7002", fetched_at=utcnow(), sha256="0" * 64, payload={}))
        await db.commit()
    since = utcnow() - timedelta(minutes=5)
    assert await add_product_names(sessionmaker, since) == 1
    assert await names() == {("acme", "widget"): 1, ("acme", "gadget"): 1}
    assert await add_product_names(sessionmaker, since) == 0  # nothing new
    # The worker's maintenance: a full rebuild when none happened for a while, else the additions only.
    index._rebuilt_at = None
    assert await maintain_product_names(sessionmaker, since) == 2
    assert await maintain_product_names(sessionmaker, since) == 0
    assert index._rebuilt_at is not None

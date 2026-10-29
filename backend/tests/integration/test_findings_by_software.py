"""The findings by software entry: counts, the version an update needs, and the filters they share."""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.identity.index import rebuild_product_names
from bgk_vuln_radar.matching.engine import match_site
from bgk_vuln_radar.models import Finding, FindingEvent, KevEntry, VulnAffected, Vulnerability
from bgk_vuln_radar.models.base import utcnow
from matching_scenario import add_software

from conftest import create_site, login

pytestmark = pytest.mark.db


async def cve(
    sessionmaker: async_sessionmaker[AsyncSession], cve_id: str, product: str, bound: dict[str, str], cvss: float
) -> None:
    async with sessionmaker() as db:
        db.add(Vulnerability(id=cve_id, state="published", cvss_score=cvss, published_at=utcnow() - timedelta(days=9)))
        await db.flush()
        db.add(
            VulnAffected(
                vuln_id=cve_id,
                feed="cvelist",
                origin="cna",
                key_type="vp",
                key=f"google:{product.lower()}",
                vendor="Google",
                product=product,
                ranges=[{"status": "affected", "scheme": "generic", **bound}],
                quality="range",
                platforms=[],
            )
        )
        await db.commit()


async def test_findings_by_software_say_what_an_update_resolves(
    client: httpx.AsyncClient, make_admin: Callable[..., object], sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    await cve(sessionmaker, "CVE-2026-1001", "Chrome", {"fixed": "144.0.7559.60"}, 8.8)
    await cve(sessionmaker, "CVE-2026-1002", "Chrome", {"fixed": "152.0.7977.65"}, 9.8)
    await cve(sessionmaker, "CVE-2026-1003", "Chrome", {"fixed": "146.0.7680.72"}, 5.0)
    await cve(sessionmaker, "CVE-2026-1004", "Chrome", {"last_affected": "150.0"}, 5.0)  # no fix named
    await cve(sessionmaker, "CVE-2026-2001", "Earth", {"fixed": "8.0"}, 5.0)
    async with sessionmaker() as db:
        db.add(KevEntry(cve_id="CVE-2026-2001", date_added=utcnow().date()))
        await db.commit()
    await rebuild_product_names(sessionmaker)
    site = await create_site(sessionmaker, "bga")
    await add_software(
        sessionmaker,
        site,
        [
            ("Google", "Google Chrome", "143.0.7499.170", "Microsoft Windows 11"),
            ("Google", "Google Earth", "7.3", "Microsoft Windows 11"),
        ],
    )
    await match_site(sessionmaker, site)
    await login(client, await make_admin())  # type: ignore[misc]

    page = (await client.get("/api/sites/bga/findings/by-software")).json()
    assert page["total"] == 2
    earth, chrome = page["items"]  # Earth's finding is in KEV: P1 first, however few
    assert (earth["software"]["product"], earth["priority"], earth["kev"], earth["update_to"]) == (
        "Google Earth",
        "P1",
        1,
        "8.0",
    )
    assert (chrome["findings"], chrome["p2"], chrome["p3"], chrome["p4"]) == (4, 1, 1, 2)
    assert (chrome["update_to"], chrome["without_fix"]) == ("152.0.7977.65", 1)

    # The same filters as the list; and the list shows the fix a range names.
    only_p2 = (await client.get("/api/sites/bga/findings/by-software", params={"priority": "P2"})).json()
    assert [(g["software"]["product"], g["findings"]) for g in only_p2["items"]] == [("Google Chrome", 1)]
    listed = (await client.get("/api/sites/bga/findings", params={"software": chrome["software"]["id"]})).json()[
        "items"
    ]
    assert {f["vuln_id"]: f["fixed"] for f in listed} == {
        "CVE-2026-1001": "144.0.7559.60",
        "CVE-2026-1002": "152.0.7977.65",
        "CVE-2026-1003": "146.0.7680.72",
        "CVE-2026-1004": None,
    }


async def test_a_mails_link_shows_the_news_since_its_digest_started(
    client: httpx.AsyncClient, make_admin: Callable[..., object], sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    await cve(sessionmaker, "CVE-2026-1001", "Chrome", {"fixed": "144.0.7559.60"}, 8.8)
    await cve(sessionmaker, "CVE-2026-1002", "Chrome", {"fixed": "152.0.7977.65"}, 9.8)
    await rebuild_product_names(sessionmaker)
    site = await create_site(sessionmaker, "bga")
    await add_software(sessionmaker, site, [("Google", "Google Chrome", "143.0.7499.170", "Microsoft Windows 11")])
    await match_site(sessionmaker, site)  # the baseline: no news
    now = utcnow()
    async with sessionmaker() as db:
        older, newer = (await db.scalars(select(Finding).order_by(Finding.vuln_id))).all()
        for finding, ago in ((older, timedelta(days=2)), (newer, timedelta(hours=1))):
            db.add(
                FindingEvent(
                    site_id=site, finding_id=finding.id, kind="raised", priority="P1", previous="P2", at=now - ago
                )
            )
        await db.commit()
    await login(client, await make_admin())  # type: ignore[misc]

    since = {"news_since": (now - timedelta(days=1)).isoformat()}
    listed = (await client.get("/api/sites/bga/findings", params=since)).json()
    assert [f["vuln_id"] for f in listed["items"]] == ["CVE-2026-1002"]
    grouped = (await client.get("/api/sites/bga/findings/by-software", params=since)).json()
    assert [g["findings"] for g in grouped["items"]] == [1]
    # A time without its zone is none.
    naive = {"news_since": "2026-10-26T06:00:00"}
    assert (await client.get("/api/sites/bga/findings", params=naive)).status_code == 422

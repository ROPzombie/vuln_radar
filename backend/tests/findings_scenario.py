"""A site with two teams and findings on their software, for triage and the radar."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.identity.index import rebuild_product_names
from bgk_vuln_radar.matching.engine import match_site
from bgk_vuln_radar.models import Finding, Software, SoftwareTeam, SourceState, VulnAffected, Vulnerability
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.normalize.runner import normalizer_version
from matching_scenario import add_software

from conftest import create_site, create_team


async def cve(
    sessionmaker: async_sessionmaker[AsyncSession], cve_id: str, product: str, fixed: str, cvss: float
) -> None:
    async with sessionmaker() as db:
        published = utcnow() - timedelta(days=400)
        db.add(Vulnerability(id=cve_id, state="published", cvss_score=cvss, published_at=published))
        await db.flush()
        db.add(
            VulnAffected(
                vuln_id=cve_id,
                feed="cvelist",
                origin="cna",
                key_type="vp",
                key=f"acme:{product.lower()}",
                vendor="Acme",
                product=product,
                ranges=[{"status": "affected", "scheme": "generic", "fixed": fixed}],
                quality="range",
                platforms=[],
            )
        )
        await db.commit()


async def two_teams(sessionmaker: async_sessionmaker[AsyncSession]) -> dict[str, Any]:
    """Site BGA: Acme Widget 1.0 of team Linux with two CVEs (one P2), Acme Gadget 4.0 of team Windows; matched."""
    async with sessionmaker() as db:  # the feeds have data: news about them is news
        for feed in ("cvelist", "cisa_kev"):
            done = {"normalized_through": 1, "normalizer_version": normalizer_version(feed)}
            await db.execute(pg_insert(SourceState).values(name=feed, **done))
        await db.commit()
    await cve(sessionmaker, "CVE-2025-1001", "Widget", "2.0", 9.8)
    await cve(sessionmaker, "CVE-2025-1002", "Widget", "2.1", 5.0)
    await cve(sessionmaker, "CVE-2025-2001", "Gadget", "5.0", 5.0)
    await rebuild_product_names(sessionmaker)
    site = await create_site(sessionmaker, "bga")
    teams = {slug: await create_team(sessionmaker, site, slug) for slug in ("linux", "windows")}
    await add_software(
        sessionmaker, site, [("Acme", "Widget", "1.0", "Ubuntu Linux 24.04"), ("Acme", "Gadget", "4.0", "Windows 11")]
    )
    async with sessionmaker() as db:
        for product, team in (("Widget", "linux"), ("Gadget", "windows")):
            software = await db.scalar(select(Software.id).where(Software.product == product))
            db.add(SoftwareTeam(software_id=software, team_id=teams[team], installations=1))
        await db.commit()
    await match_site(sessionmaker, site)
    async with sessionmaker() as db:
        found: dict[str, Any] = {f.vuln_id: str(f.id) for f in await db.scalars(select(Finding))}
        found["widget"] = str(await db.scalar(select(Software.id).where(Software.product == "Widget")))
    found["site"] = site
    return found

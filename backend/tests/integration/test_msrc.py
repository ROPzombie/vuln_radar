"""Microsoft's Security Update Guide against the database: the months read, Edge's findings, Windows' KB."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.matching.engine import match_site
from bgk_vuln_radar.matching.fixes import first_fix
from bgk_vuln_radar.models import Finding, MsrcStatus, SourceState, VulnAffected, Vulnerability
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.normalize.runner import normalize
from bgk_vuln_radar.sources.msrc import MsrcUpdates
from bgk_vuln_radar.sources.runner import run_connector
from matching_scenario import add_software
from msrc_feed import EDGE_CVE, WINDOWS_CVE, FakeMsrc

from conftest import create_site

pytestmark = pytest.mark.db


async def _no_wait(seconds: float) -> None:
    del seconds


async def load(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, fake: FakeMsrc) -> str:
    async with httpx.AsyncClient(transport=httpx.MockTransport(fake.handler)) as http:
        summary = await run_connector(MsrcUpdates(sleep=_no_wait), sessionmaker, http, settings)
    return summary.status


def months(revised: str = "2026-10-27T07:00:00Z") -> dict[str, Any]:
    now = utcnow()
    return {
        "2026-Oct": (now - timedelta(days=14), revised, [WINDOWS_CVE, EDGE_CVE]),
        "2026-Sep": (now - timedelta(days=49), "2026-10-20T07:00:00Z", []),
        "2024-Oct": (now - timedelta(days=740), "2024-10-08T07:00:00Z", [WINDOWS_CVE]),  # out of the window
    }


async def test_the_months_of_a_year_are_read_and_again_when_revised(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    fake = FakeMsrc(months())
    assert await load(sessionmaker, settings, fake) == "success"
    assert fake.requests == ["updates", "cvrf/2026-Oct", "cvrf/2026-Sep"]  # the newest first
    async with sessionmaker() as db:
        state = await db.get(SourceState, "msrc")
    assert state is not None and state.cursor == {
        "months": {"2026-Oct": "2026-10-27T07:00:00Z", "2026-Sep": "2026-10-20T07:00:00Z"},
        "format": MsrcUpdates.FORMAT,
    }
    fake.requests.clear()
    assert await load(sessionmaker, settings, fake) == "not_modified"
    assert fake.requests == ["updates"]
    # An update made the connector read more from a document: it reads the months once more, revised or not.
    async with sessionmaker() as db:
        state = await db.get(SourceState, "msrc")
        assert state is not None
        state.cursor = {"months": dict(state.cursor["months"])}  # as a release before the format wrote it
        await db.commit()
    fake.requests.clear()
    assert await load(sessionmaker, settings, fake) == "success"
    assert fake.requests == ["updates", "cvrf/2026-Oct", "cvrf/2026-Sep"]
    fake.requests.clear()
    assert await load(sessionmaker, settings, fake) == "not_modified"
    fake.months = months(revised="2026-10-28T07:00:00Z")  # Microsoft revised October
    fake.requests.clear()
    assert await load(sessionmaker, settings, fake) == "success"
    assert fake.requests == ["updates", "cvrf/2026-Oct"]


async def test_edge_gets_chromiums_cves_and_windows_names_the_kb(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    published = utcnow() - timedelta(days=14)
    async with sessionmaker() as db:  # as the CVE list has them: Chrome's names Chrome, Microsoft's the build
        for cve in ("CVE-2026-100200", "CVE-2026-102299"):
            db.add(Vulnerability(id=cve, state="published", cvss_score=8.8, published_at=published))
        await db.flush()
        db.add(
            VulnAffected(
                vuln_id="CVE-2026-100200",
                feed="cvelist",
                origin="cna",
                key_type="vp",
                key="microsoft:windows 11 version 24h2",
                vendor="Microsoft",
                product="Windows 11 Version 24H2",
                ranges=[
                    {"status": "affected", "scheme": "custom", "introduced": "10.0.26100.0", "fixed": "10.0.26100.9711"}
                ],
                quality="range",
                platforms=[],
            )
        )
        await db.commit()
    assert await load(sessionmaker, settings, FakeMsrc(months())) == "success"
    assert (await normalize(sessionmaker, "msrc")).problems == 0
    site = await create_site(sessionmaker, "bga")
    await add_software(sessionmaker, site, [("Microsoft", "Edge", "154.0.4258.42", "Microsoft Windows 11")])
    await add_software(sessionmaker, site, [("Microsoft", "Windows 11", "24H2", "Microsoft Windows 11")], is_os=True)
    await match_site(sessionmaker, site)
    async with sessionmaker() as db:
        found = {(f.product, f.vuln_id): f for f in await db.scalars(select(Finding))}
        rows = (await db.scalars(select(VulnAffected).where(VulnAffected.feed == "msrc"))).all()
    assert {row.product for row in rows} == {
        "Windows 11 Version 24H2",
        "Windows Server 2025",
        "Microsoft Edge (Chromium-based)",
    }
    edge = found[("Edge", "CVE-2026-102299")]
    assert (edge.confidence, [item["feed"] for item in edge.evidence]) == ("confirmed", ["msrc"])
    windows = found[("Windows 11", "CVE-2026-100200")]
    fix = first_fix(windows.evidence)
    assert fix is not None and (fix.version, fix.advisory) == ("10.0.26100.9711", "KB5127648")
    # Microsoft has seen it exploited: a P1, as KEV would make it.
    assert (windows.priority, windows.priority_reason) == ("P1", "exploited (Microsoft)")
    assert (edge.priority, edge.priority_reason) == ("P3", "CVSS 8.8")  # Chromium's CVE: no status
    async with sessionmaker() as db:
        statuses = {
            s.cve_id: (s.exploited, s.publicly_disclosed, s.month) for s in await db.scalars(select(MsrcStatus))
        }
    assert statuses == {"CVE-2026-100200": (True, False, "2026-Oct")}

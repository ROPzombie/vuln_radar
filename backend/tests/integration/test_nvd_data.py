"""NVD against the database: a walk that resumes, NVD's data beside the CVE list's, and its products in the findings."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.identity.index import rebuild_product_names
from bgk_vuln_radar.matching.engine import match_site
from bgk_vuln_radar.models import Finding, RawRecord, SourceState, VulnAffected, Vulnerability, VulnMetric
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.normalize.runner import normalize, pending
from bgk_vuln_radar.sources.http import FeedHTTPError
from bgk_vuln_radar.sources.nvd import NvdCves
from bgk_vuln_radar.sources.runner import run_connector
from matching_scenario import add_software
from nvd_api import DEFERRED, FIREFOX_ON_WINDOWS, LOG4J, PAN_OS, REJECTED, FakeNvd, match, node, record

from conftest import create_site, login

pytestmark = pytest.mark.db

ALL = [PAN_OS, LOG4J, FIREFOX_ON_WINDOWS, DEFERRED, REJECTED]


async def _no_wait(seconds: float) -> None:
    del seconds


async def load(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, fake: FakeNvd, **run: Any) -> None:
    async with httpx.AsyncClient(transport=httpx.MockTransport(fake.handler)) as http:
        summary = await run_connector(NvdCves(sleep=_no_wait), sessionmaker, http, settings, **run)
    assert summary.status == "success", summary


async def cvelist_rows(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    """What the CVE list says: log4j with the CNA's score, the old Firefox CVE without any."""
    async with sessionmaker() as db:
        db.add(Vulnerability(id="CVE-2021-44228", state="published", cvss_score=10.0, cvss_version="3.1"))
        db.add(Vulnerability(id="CVE-2007-3285", state="published", published_at=utcnow()))
        await db.flush()
        db.add(VulnMetric(vuln_id="CVE-2021-44228", provider="cna", version="3.1", feed="cvelist", score=10.0))
        await db.commit()


async def test_a_failed_first_walk_resumes_from_its_saved_progress(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(NvdCves, "PAGE", 2)
    fake = FakeNvd(ALL, fail={4})
    async with httpx.AsyncClient(transport=httpx.MockTransport(fake.handler)) as http:
        with pytest.raises(FeedHTTPError):
            await run_connector(NvdCves(sleep=_no_wait), sessionmaker, http, settings, batch_size=2)
    async with sessionmaker() as db:
        state = await db.get(SourceState, "nvd")
        assert state is not None and state.consecutive_failures == 1
        # Saved with the batch after the page that completed it: one page behind at most.
        assert state.cursor["walk"]["index"] == 2
        # Normalised in part, its first part would be baseline and the rest news (3,100 findings on
        # 2026-10-26, when the catch-up job normalised the walk while it ran): it waits for the end.
        assert not await pending(db, "nvd")

    fake.fail.clear()
    await load(sessionmaker, settings, fake, batch_size=2)
    assert fake.starts() == [0, 2, 4, 2, 4]
    async with sessionmaker() as db:
        stored = await db.scalar(select(func.count()).select_from(RawRecord).where(RawRecord.source == "nvd"))
        state = await db.get(SourceState, "nvd")
    assert stored == 5
    assert state is not None and set(state.cursor) == {"since"}
    async with sessionmaker() as db:
        assert await pending(db, "nvd")


async def test_nvds_scores_status_and_products_beside_the_cve_lists(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    await cvelist_rows(sessionmaker)
    await load(sessionmaker, settings, FakeNvd(ALL))
    assert (await normalize(sessionmaker, "nvd")).problems == 0
    async with sessionmaker() as db:
        vulns = {v.id: v for v in await db.scalars(select(Vulnerability))}
        metrics = set((await db.execute(select(VulnMetric.vuln_id, VulnMetric.provider, VulnMetric.version))).all())
        firefox = (await db.scalars(select(VulnAffected).where(VulnAffected.vuln_id == "CVE-2007-3285"))).one()
    # The CNA's score stays shown; NVD's fills in where the CVE list has none.
    assert (vulns["CVE-2021-44228"].cvss_provider, vulns["CVE-2021-44228"].nvd_status) == ("cna", "Analyzed")
    old = vulns["CVE-2007-3285"]
    assert (old.cvss_provider, old.cvss_version, old.cvss_score, old.attack_vector) == ("nvd", "2.0", 6.8, "NETWORK")
    # NVD names it before the CVE list does: a row to hang it on, which the CVE list fills in.
    early = vulns["CVE-2024-3400"]
    assert (early.state, early.cvss_provider, early.nvd_status) == ("published", "nvd", "Analyzed")
    assert vulns["CVE-2025-2707"].nvd_status == "Deferred"
    assert "CVE-2024-3892" not in vulns  # rejected, and unknown to the CVE list: nothing to keep
    assert {("CVE-2021-44228", "nvd", "3.1"), ("CVE-2021-44228", "nvd", "2.0")} <= metrics
    assert (firefox.feed, firefox.key, firefox.platforms) == ("nvd", "mozilla:firefox", ["windows"])

    # Normalised again: replaced, not added.
    await normalize(sessionmaker, "nvd", everything=True)
    async with sessionmaker() as db:
        rows = await db.scalar(select(func.count()).select_from(VulnAffected).where(VulnAffected.feed == "nvd"))
    assert rows == 4  # PAN-OS, log4j, the Siemens firmware, Firefox: per product and system


async def test_nvds_products_make_findings_on_their_systems_only(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    await cvelist_rows(sessionmaker)
    site = await create_site(sessionmaker, "bga")
    await add_software(
        sessionmaker,
        site,
        [
            ("Mozilla", "Mozilla Firefox", "2.0.0.3", "Microsoft Windows 11"),
            ("Mozilla", "Mozilla Firefox", "2.0.0.3", "Ubuntu Linux 22.04"),
        ],
    )
    await match_site(sessionmaker, site)  # before NVD: nothing names Firefox
    await load(sessionmaker, settings, FakeNvd(ALL))
    await normalize(sessionmaker, "nvd")
    await rebuild_product_names(sessionmaker)
    await match_site(sessionmaker, site)
    async with sessionmaker() as db:
        (finding,) = await db.scalars(select(Finding))
    assert (finding.vuln_id, finding.platform, finding.verdict) == ("CVE-2007-3285", "Microsoft Windows 11", "affected")
    assert finding.evidence[0]["feed"] == "nvd" and finding.evidence[0]["key"] == "mozilla:firefox"
    assert finding.is_baseline  # NVD's first load brings old CVEs, not news

    await login(client, await make_admin())  # type: ignore[misc]
    (listed,) = (await client.get("/api/sites/bga/findings")).json()["items"]
    assert listed["source"].startswith("NVD")
    vuln = (await client.get("/api/vulnerabilities/CVE-2021-44228")).json()
    assert vuln["nvd_status"] == "Analyzed"
    assert {(m["provider"], m["version"]) for m in vuln["metrics"]} == {("cna", "3.1"), ("nvd", "3.1"), ("nvd", "2.0")}
    assert [a["origin"] for a in vuln["affected"]] == ["nvd", "nvd"]


async def test_nvd_decides_only_where_it_bounds_the_versions(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    """NVD lists the products of old CVEs without versions (EdgeHTML's of 2017): such statements make no finding."""
    legacy = record(
        "CVE-2017-8728",
        published="2017-09-13T01:29:00.000",
        configurations=[{"nodes": [node(match("cpe:2.3:a:example:agent:*:*:*:*:*:*:*:*"))]}],
    )
    vague = record(
        "CVE-2017-16414",
        published="2017-12-09T06:29:00.000",
        configurations=[{"nodes": [node(match("cpe:2.3:a:example:agent:*:*:*:*:*:*:*:*", versionStartIncluding="-"))]}],
    )
    bounded = record(
        "CVE-2026-9000",
        configurations=[
            {"nodes": [node(match("cpe:2.3:a:example:agent:*:*:*:*:*:*:*:*", versionEndExcluding="150.0"))]}
        ],
    )
    async with sessionmaker() as db:
        for cve in ("CVE-2017-8728", "CVE-2017-16414", "CVE-2026-9000"):
            db.add(Vulnerability(id=cve, state="published"))
        await db.commit()
    await load(sessionmaker, settings, FakeNvd([legacy, vague, bounded]))
    await normalize(sessionmaker, "nvd")
    await rebuild_product_names(sessionmaker)
    site = await create_site(sessionmaker, "bga")
    await add_software(sessionmaker, site, [("Example", "Example Agent", "143.0.3650.96", "Microsoft Windows 11")])
    await match_site(sessionmaker, site)
    async with sessionmaker() as db:
        assert list(await db.scalars(select(Finding.vuln_id))) == ["CVE-2026-9000"]

"""BSI's WID advisories against the database: the paced walk, its limits, and the findings they decide."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.identity.index import rebuild_product_names
from bgk_vuln_radar.matching.engine import match_site
from bgk_vuln_radar.models import Finding, FindingEvent, IngestError, SourceState, VulnAffected
from bgk_vuln_radar.normalize.runner import normalize
from bgk_vuln_radar.sources.bsi_wid import BsiWid
from bgk_vuln_radar.sources.http import FeedHTTPError
from bgk_vuln_radar.sources.runner import run_connector
from bsi_wid_feed import OPEN_SOURCE, SECUREPOINT, FakeBsi, csaf, ranged
from matching_scenario import add_software

from conftest import create_site, login

pytestmark = pytest.mark.db


async def _no_wait(seconds: float) -> None:
    del seconds


def documents(*advisories: tuple[str, dict[str, Any]]) -> dict[str, tuple[str, dict[str, Any]]]:
    """The directory: each advisory under its path, with when it changed."""
    return {f"2026/{doc['document']['tracking']['id'].lower()}.json": (changed, doc) for changed, doc in advisories}


UTM = csaf(1, [SECUREPOINT], {"CVE-2026-90001": ["T050001", "T050002"]})
XZ = csaf(2, [OPEN_SOURCE], {"CVE-2026-90002": ["T070001"]}, title="xz: Schwachstelle")
GATEWAY = csaf(3, [OPEN_SOURCE], {"CVE-2026-90003": ["T070001"]}, title="xz: noch eine")


async def load(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, fake: FakeBsi) -> str:
    async with httpx.AsyncClient(transport=httpx.MockTransport(fake.handler)) as http:
        summary = await run_connector(BsiWid(sleep=_no_wait), sessionmaker, http, settings, batch_size=1)
    return summary.status


async def cursor(sessionmaker: async_sessionmaker[AsyncSession]) -> dict[str, Any]:
    async with sessionmaker() as db:
        state = await db.get(SourceState, "bsi_wid")
    assert state is not None
    return dict(state.cursor)


async def test_the_first_load_walks_in_parts_newest_first_then_reads_what_changed(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(BsiWid, "PER_RUN", 2)
    fake = FakeBsi(
        documents(("2026-10-26T23:00:00+0000", UTM), ("2026-10-25T23:00:00+0000", XZ), ("2026-10-24", GATEWAY))
    )
    assert await load(sessionmaker, settings, fake) == "success"
    walk = await cursor(sessionmaker)
    assert walk["loading"] and walk["pass"]["top"] == "2026-10-26T23:00:00+0000"  # its share: on in the next run
    assert fake.requests == ["changes.csv", "2026/wid-sec-w-2026-1.json", "2026/wid-sec-w-2026-2.json"]
    fake.requests.clear()
    assert await load(sessionmaker, settings, fake) == "success"
    assert fake.requests == ["changes.csv", "2026/wid-sec-w-2026-3.json"]
    assert await cursor(sessionmaker) == {"since": "2026-10-26T23:00:00+0000"}  # through: no longer loading

    # Later: what changed since; nothing changed is a 304.
    fake.requests.clear()
    fake.documents["2026/wid-sec-w-2026-2.json"] = ("2026-10-27T09:00:00+0000", XZ)
    assert await load(sessionmaker, settings, fake) == "success"
    assert fake.requests == ["changes.csv", "2026/wid-sec-w-2026-2.json"]
    fake.requests.clear()
    assert await load(sessionmaker, settings, fake) == "not_modified"
    assert fake.requests == ["changes.csv"]

    assert (await normalize(sessionmaker, "bsi_wid")).problems == 0
    async with sessionmaker() as db:
        rows = {(row.vuln_id, row.key, row.advisory) for row in await db.scalars(select(VulnAffected))}
    assert rows == {
        ("CVE-2026-90001", "securepoint:utm", "WID-SEC-W-2026-1"),
        ("CVE-2026-90002", ":xz", "WID-SEC-W-2026-2"),
        ("CVE-2026-90003", ":xz", "WID-SEC-W-2026-3"),
    }


async def test_a_missing_document_is_a_problem_and_a_limit_ends_a_run_early(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    fake = FakeBsi(documents(("2026-10-26", UTM), ("2026-10-25", XZ), ("2026-10-24", GATEWAY)))
    fake.fail = {"2026/wid-sec-w-2026-1.json": 403}
    with pytest.raises(FeedHTTPError):  # refused at its first document: BSI refuses the host
        await load(sessionmaker, settings, fake)
    fake.fail = {"2026/wid-sec-w-2026-2.json": 404, "2026/wid-sec-w-2026-3.json": 403}
    assert await load(sessionmaker, settings, fake) == "success"  # a limit after the first: not a failure
    walk = await cursor(sessionmaker)
    assert walk["pass"]["below"] == ["2026-10-25", "2026/wid-sec-w-2026-2.json"] and walk["loading"]
    fake.fail = {}
    fake.requests.clear()
    assert await load(sessionmaker, settings, fake) == "success"
    assert fake.requests == ["changes.csv", "2026/wid-sec-w-2026-3.json"]  # on where it stopped
    async with sessionmaker() as db:
        problems = [error.source_id for error in await db.scalars(select(IngestError))]
    assert problems == ["2026/wid-sec-w-2026-2.json"]


async def test_bsi_names_the_fix_of_software_whose_cve_records_do_not(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    site = await create_site(sessionmaker, "bga")
    installed = ["14.1.9.1", "14.1.9.2", "12.8.6", "12.8.7"]
    await add_software(sessionmaker, site, [("Securepoint", "UTM", version, "") for version in installed])
    await match_site(sessionmaker, site)  # the site's baseline, before BSI's data
    monkeypatch.setattr(BsiWid, "PER_RUN", 1)
    fake = FakeBsi(documents(("2026-10-26", UTM), ("2026-10-25", XZ)))

    async def load_and_match() -> list[tuple[str, str, str]]:
        await load(sessionmaker, settings, fake)
        await normalize(sessionmaker, "bsi_wid")
        await rebuild_product_names(sessionmaker)
        await match_site(sessionmaker, site)
        async with sessionmaker() as db:
            rows = await db.execute(
                select(Finding.version, Finding.vuln_id, FindingEvent.kind).outerjoin(
                    FindingEvent, FindingEvent.finding_id == Finding.id
                )
            )
            return sorted((version, cve, kind or "-") for version, cve, kind in rows)

    # Still loading: what BSI says is listed, not news. Each branch has its own fix.
    assert await load_and_match() == [("12.8.6", "CVE-2026-90001", "-"), ("14.1.9.1", "CVE-2026-90001", "-")]
    assert await load_and_match() == [("12.8.6", "CVE-2026-90001", "-"), ("14.1.9.1", "CVE-2026-90001", "-")]
    async with sessionmaker() as db:
        evidence = (await db.scalar(select(Finding.evidence).where(Finding.version == "14.1.9.1"))) or []
    assert [(item["feed"], item["advisory"]) for item in evidence] == [("bsi_wid", "WID-SEC-W-2026-1")]

    # Through: a new advisory is news.
    newer = {
        "category": "vendor",
        "name": "Securepoint",
        "branches": [{"category": "product_name", "name": "UTM", "branches": [ranged("<14.1.9.3", "T080001")]}],
    }
    fake.documents["2026/wid-sec-w-2026-4.json"] = ("2026-10-27", csaf(4, [newer], {"CVE-2026-90004": ["T080001"]}))
    found = await load_and_match()
    assert ("14.1.9.1", "CVE-2026-90004", "new") in found and ("14.1.9.2", "CVE-2026-90004", "new") in found


async def test_an_advisory_is_looked_up_by_its_id_with_the_callers_findings(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    site = await create_site(sessionmaker, "bga")
    await add_software(
        sessionmaker, site, [("Securepoint", "UTM", "14.1.9.1", ""), ("Securepoint", "UTM", "12.8.7", "")]
    )
    fake = FakeBsi(documents(("2026-10-26", UTM), ("2026-10-25", XZ)))
    assert await load(sessionmaker, settings, fake) == "success"
    await normalize(sessionmaker, "bsi_wid")
    await rebuild_product_names(sessionmaker)
    await match_site(sessionmaker, site)

    await login(client, await make_admin())  # type: ignore[misc]
    for key in ("WID-SEC-W-2026-1", "wid-sec-2026-1"):  # as the CSAF names it, and as BSI's portal does
        advisory = (await client.get(f"/api/advisories/{key}")).json()
        assert (advisory["id"], advisory["source"]) == ("WID-SEC-W-2026-1", "BSI CERT-Bund (WID)")
    assert (advisory["title"], advisory["severity"]) == (UTM["document"]["title"], "high")
    assert advisory["link"] == "https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-1"
    assert advisory["products"] == [{"vendor": "Securepoint", "product": "UTM"}]
    (cve,) = advisory["cves"]
    assert (cve["id"], cve["kev"], cve["open_findings"]) == ("CVE-2026-90001", False, 1)  # 14.1.9.1; 12.8.7 is fixed
    assert (await client.get("/api/advisories/WID-SEC-W-2026-9999")).status_code == 404
    assert (await client.get("/api/advisories/CVE-2026-90001")).status_code == 404

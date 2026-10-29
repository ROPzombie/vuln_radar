"""ENISA's EUVD and ProjectDiscovery's Nuclei templates against the database: stored, and in the priorities."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from datetime import date, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.matching.engine import match_site
from bgk_vuln_radar.models import EuvdEntry, Finding, FindingEvent, NucleiTemplate, SourceState
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.normalize.runner import normalize
from bgk_vuln_radar.sources.base import FeedFormatError
from bgk_vuln_radar.sources.euvd import EuvdVulnerabilities, euvd_time
from bgk_vuln_radar.sources.http import FeedHTTPError
from bgk_vuln_radar.sources.nuclei import NucleiTemplates
from bgk_vuln_radar.sources.runner import run_connector
from findings_scenario import two_teams

from conftest import login

pytestmark = pytest.mark.db


async def _no_wait(seconds: float) -> None:
    del seconds


def euvd(
    number: int, cve: str | None, *, exploited: str | None = None, updated: str = "Oct 20, 2026, 9:00:00 AM"
) -> dict[str, Any]:
    """A record as EUVD's search answers it, shortened."""
    return {
        "id": f"EUVD-2026-{number}",
        "description": "A flaw.",
        "datePublished": updated,
        "dateUpdated": updated,
        "aliases": f"{cve}\n" if cve else "GHSA-xxxx-yyyy-zzzz\n",
        "exploitedSince": exploited,
        "baseScore": 9.8,
    }


class FakeEuvd:
    """EUVD's search: pages of ``size``, newest first, filtered by the day of their update; ``status`` (404) at
    the page ``fail``."""

    def __init__(self, records: list[dict[str, Any]], *, fail: int | None = None, status: int = 404) -> None:
        self.records, self.fail, self.status = records, fail, status
        self.pages: list[tuple[int, str | None]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        params = request.url.params
        page, size = int(params["page"]), int(params["size"])
        self.pages.append((page, params.get("fromUpdatedDate")))
        if page == self.fail:
            return httpx.Response(self.status)
        found = self.records
        if "fromUpdatedDate" in params:
            low, high = date.fromisoformat(params["fromUpdatedDate"]), date.fromisoformat(params["toUpdatedDate"])
            found = [r for r in found if (t := euvd_time(r["dateUpdated"])) and low <= t.date() <= high]
        return httpx.Response(200, json={"items": found[page * size : (page + 1) * size], "total": len(found)})


async def load_euvd(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, fake: FakeEuvd) -> str:
    async with httpx.AsyncClient(transport=httpx.MockTransport(fake.handler)) as http:
        summary = await run_connector(EuvdVulnerabilities(sleep=_no_wait), sessionmaker, http, settings, batch_size=2)
    return summary.status


def nuclei_list(*cves: str) -> bytes:
    lines = [
        json.dumps(
            {
                "ID": cve,
                "Info": {"Name": f"{cve} check", "Severity": "Critical"},
                "file_path": f"http/cves/2026/{cve}.yaml",
            }
        )
        for cve in cves
    ]
    return "\n".join([*lines, "not json", json.dumps({"ID": "no-cve"})]).encode()


async def load_nuclei(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, content: bytes) -> Any:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("if-none-match") == '"n-1"' and content == nuclei_list("CVE-2025-2001"):
            return httpx.Response(304)
        return httpx.Response(200, content=content, headers={"ETag": '"n-1"'})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        return await run_connector(NucleiTemplates(), sessionmaker, http, settings)


async def test_nuclei_templates_are_stored_and_a_shrunk_list_refused(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    first = await load_nuclei(sessionmaker, settings, nuclei_list("CVE-2025-2001"))
    assert (first.status, first.records_changed, first.problems) == ("success", 1, 2)  # two bad lines
    assert (await normalize(sessionmaker, "nuclei")).problems == 0
    async with sessionmaker() as db:
        (template,) = await db.scalars(select(NucleiTemplate))
    assert (template.cve_id, template.severity, template.path) == (
        "CVE-2025-2001",
        "critical",
        "http/cves/2026/CVE-2025-2001.yaml",
    )
    assert (await load_nuclei(sessionmaker, settings, nuclei_list("CVE-2025-2001"))).status == "not_modified"
    # Far fewer templates than before: a damaged file, not a change.
    many = nuclei_list(*(f"CVE-2026-{1000 + n}" for n in range(30)))
    assert (await load_nuclei(sessionmaker, settings, many)).status == "success"
    with pytest.raises(FeedFormatError, match="shrank from 30 to 1"):
        await load_nuclei(sessionmaker, settings, nuclei_list("CVE-2026-1000"))


async def test_euvd_walks_every_page_resumes_and_reads_updates_later(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(EuvdVulnerabilities, "PAGE", 2)
    records = [
        euvd(5, "CVE-2026-5005", exploited="Oct 26, 2026, 12:00:00 AM"),
        euvd(4, None),  # no CVE: the radar's data is about CVEs
        euvd(3, "CVE-2026-5003"),
        euvd(2, "CVE-2026-5002"),
        euvd(1, "CVE-2026-5001"),
    ]
    fake = FakeEuvd(records, fail=2)
    with pytest.raises(FeedHTTPError):
        await load_euvd(sessionmaker, settings, fake)
    async with sessionmaker() as db:
        state = await db.get(SourceState, "euvd")
    # Saved with each stored batch: one page behind at most (page 0 had a record without a CVE).
    assert state is not None and state.cursor["walk"]["page"] == 1

    fake.fail = None
    assert await load_euvd(sessionmaker, settings, fake) == "success"
    assert [page for page, _ in fake.pages] == [0, 1, 2, 1, 2]  # on from where it was saved
    async with sessionmaker() as db:
        state = await db.get(SourceState, "euvd")
    assert state is not None and set(state.cursor) == {"since"}
    assert (await normalize(sessionmaker, "euvd")).problems == 0
    async with sessionmaker() as db:
        entries = {e.cve_id: (e.euvd_id, e.exploited_since) for e in await db.scalars(select(EuvdEntry))}
    assert entries == {
        "CVE-2026-5005": ("EUVD-2026-5", date(2026, 10, 26)),
        "CVE-2026-5003": ("EUVD-2026-3", None),
        "CVE-2026-5002": ("EUVD-2026-2", None),
        "CVE-2026-5001": ("EUVD-2026-1", None),
    }

    # Later runs ask for what was updated since the day the last run began.
    fake.pages.clear()
    today = utcnow().strftime("%b %-d, %Y, 8:00:00 AM")
    records.insert(0, euvd(6, "CVE-2026-5006", exploited=today, updated=today))
    assert await load_euvd(sessionmaker, settings, fake) == "success"
    assert fake.pages == [(0, utcnow().date().isoformat())]


async def test_euvd_walks_some_pages_a_run_and_a_limit_ends_a_run_early(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ENISA limits the rate: on 2026-10-27 it answered 403 after 433 pages."""
    monkeypatch.setattr(EuvdVulnerabilities, "PAGE", 1)
    monkeypatch.setattr(EuvdVulnerabilities, "WALK_PAGES", 2)
    fake = FakeEuvd([euvd(n, f"CVE-2026-60{n:02d}") for n in range(6, 0, -1)], status=403)

    async def walked_to() -> Any:
        async with sessionmaker() as db:
            state = await db.get(SourceState, "euvd")
        assert state is not None
        return state.cursor.get("walk", {}).get("page", "done")

    assert await load_euvd(sessionmaker, settings, fake) == "success"
    assert await walked_to() == 2  # its share of the pages: on in the next run
    fake.fail = 3
    assert await load_euvd(sessionmaker, settings, fake) == "success"  # page 2, then the limit: not a failure
    assert await walked_to() == 3
    with pytest.raises(FeedHTTPError):  # refused at its first page: ENISA refuses the host
        await load_euvd(sessionmaker, settings, fake)
    fake.fail = None
    for expected in (5, "done"):
        assert await load_euvd(sessionmaker, settings, fake) == "success"
        assert await walked_to() == expected
    assert [page for page, _ in fake.pages] == [0, 1, 2, 3, 3, 3, 4, 5]
    await normalize(sessionmaker, "euvd")
    async with sessionmaker() as db:
        assert len(list(await db.scalars(select(EuvdEntry)))) == 6


async def test_exploited_in_euvd_is_p1_a_nuclei_template_p2(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    found = await two_teams(sessionmaker)  # Widget: CVE-2025-1001 (P2 by CVSS), CVE-2025-1002; Gadget: CVE-2025-2001
    fake = FakeEuvd([euvd(10, "CVE-2025-1002", exploited="Oct 1, 2026, 12:00:00 AM")])
    assert await load_euvd(sessionmaker, settings, fake) == "success"
    await normalize(sessionmaker, "euvd")
    await load_nuclei(sessionmaker, settings, nuclei_list("CVE-2025-2001"))
    await normalize(sessionmaker, "nuclei")
    await match_site(sessionmaker, found["site"])
    async with sessionmaker() as db:
        priorities = {f.vuln_id: (f.priority, f.priority_reason) for f in await db.scalars(select(Finding))}
        events = list(await db.scalars(select(FindingEvent)))
    assert priorities["CVE-2025-1002"] == ("P1", "exploited (ENISA EUVD)")
    assert priorities["CVE-2025-2001"] == ("P2", "public exploit (Nuclei)")
    assert events == []  # the feeds' first load: no news

    await match_site(sessionmaker, found["site"])  # the site knows both feeds now
    fake.records.insert(0, euvd(11, "CVE-2025-1001", exploited="Oct 27, 2026, 12:00:00 AM"))
    async with sessionmaker() as db:  # as a run of two days ago, so that the next one asks for the update
        state = await db.get(SourceState, "euvd")
        assert state is not None
        state.cursor = {"since": (utcnow().date() - timedelta(days=2)).isoformat()}
        await db.commit()
    fake.records[0]["dateUpdated"] = utcnow().strftime("%b %-d, %Y, 8:00:00 AM")
    assert await load_euvd(sessionmaker, settings, fake) == "success"
    await normalize(sessionmaker, "euvd")
    await match_site(sessionmaker, found["site"])
    async with sessionmaker() as db:
        raised = [(e.kind, e.priority, e.reason) for e in await db.scalars(select(FindingEvent))]
    assert raised == [("raised", "P1", "exploited (ENISA EUVD)")]

    await login(client, await make_admin())  # type: ignore[misc]
    lookup = (await client.get("/api/vulnerabilities/EUVD-2026-10")).json()
    assert (lookup["id"], lookup["euvd"]) == (
        "CVE-2025-1002",
        {"euvd_id": "EUVD-2026-10", "exploited_since": "2026-10-01"},
    )
    (affected,) = (await client.get("/api/vulnerabilities/EUVD-2026-10/findings")).json()
    assert affected["vuln_id"] == "CVE-2025-1002"
    detail = (await client.get(f"/api/sites/bga/findings/{found['CVE-2025-2001']}")).json()
    (template,) = detail["rapid7_content"]["exploits"]
    assert (template["source"], template["id"], template["severity"]) == (
        "nuclei",
        "http/cves/2026/CVE-2025-2001.yaml",
        "critical",
    )
    assert uuid.UUID(detail["id"]) and detail["euvd"] is None

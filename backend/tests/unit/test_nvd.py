"""NVD: the feed's walks and windows through a fake API, and what the normaliser makes of its records."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from bgk_vuln_radar.matching.systems import applies, families
from bgk_vuln_radar.normalize.cvss import Metric
from bgk_vuln_radar.normalize.nvd import NvdError, parse_nvd
from bgk_vuln_radar.sources import nvd as nvd_source
from bgk_vuln_radar.sources.base import FeedFormatError, FeedRecord, FetchContext, RecordProblem
from bgk_vuln_radar.sources.http import FeedClient, FeedHTTPError
from bgk_vuln_radar.sources.nvd import NvdCves, api_time, trim
from nvd_api import DEFERRED, FIREFOX_ON_WINDOWS, LOG4J, PAN_OS, REJECTED, FakeNvd, record

from conftest import make_settings

NOW = datetime(2026, 10, 26, 20, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def small_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pages of two records, overlapping by one in windows; the clock stands at ``NOW``."""
    monkeypatch.setattr(NvdCves, "PAGE", 2)
    monkeypatch.setattr(NvdCves, "PAGE_OVERLAP", 1)
    monkeypatch.setattr(nvd_source, "utcnow", lambda: NOW)


async def run(
    fake: FakeNvd, cursor: dict[str, Any] | None = None, **settings: Any
) -> tuple[FetchContext, list[FeedRecord | RecordProblem], list[float]]:
    pauses: list[float] = []

    async def sleep(seconds: float) -> None:
        pauses.append(seconds)

    http = httpx.AsyncClient(transport=httpx.MockTransport(fake.handler))
    configured = make_settings(**settings)
    client = FeedClient(http, NvdCves.allowed_hosts, auth_headers=NvdCves.auth_headers(configured), attempts=1)
    ctx = FetchContext(client=client, cursor=cursor or {}, settings=configured)
    items = [item async for item in NvdCves(sleep=sleep).fetch(ctx)]
    return ctx, items, pauses


def ids(items: list[FeedRecord | RecordProblem]) -> list[str]:
    return [item.source_id for item in items if isinstance(item, FeedRecord)]


def changed(cve_id: str, when: datetime) -> dict[str, Any]:
    return record(cve_id, published=f"2026-01-{int(cve_id[-2:]):02d}T00:00:00.000", modified=api_time(when)[:23])


# --- the feed ---------------------------------------------------------------------


def test_records_keep_nvds_part_only() -> None:
    kept = trim(PAN_OS["cve"])
    assert sorted(kept) == ["configurations", "id", "lastModified", "metrics", "published", "vulnStatus"]
    assert [m["source"] for m in kept["metrics"]["cvssMetricV31"]] == ["nvd@nist.gov"]  # not the CNA's
    assert kept["configurations"][0]["nodes"][0]["cpeMatch"][0] == {
        "vulnerable": True,
        "criteria": "cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:-:*:*:*:*:*:*",
    }
    assert trim(DEFERRED["cve"])["metrics"] == {}


async def test_the_first_run_walks_the_whole_list_and_saves_its_progress() -> None:
    fake = FakeNvd([PAN_OS, LOG4J, FIREFOX_ON_WINDOWS, DEFERRED, REJECTED])
    ctx, items, pauses = await run(fake)
    assert ids(items) == ["CVE-2007-3285", "CVE-2021-44228", "CVE-2024-3400", "CVE-2024-3892", "CVE-2025-2707"]
    assert fake.starts() == [0, 2, 4]
    assert not any("lastModStartDate" in r.url.params for r in fake.requests)
    assert ctx.progress == {"walk": {"index": 5, "started": NOW.isoformat()}}
    assert ctx.cursor == {"since": (NOW - timedelta(hours=1)).isoformat()}
    assert pauses == [6.5, 6.5]  # 5 requests in 30 seconds without a key


async def test_a_failed_walk_resumes_where_its_progress_was_saved() -> None:
    fake = FakeNvd([PAN_OS, LOG4J, FIREFOX_ON_WINDOWS, DEFERRED, REJECTED], fail={4})
    ctx = FetchContext(
        client=FeedClient(
            httpx.AsyncClient(transport=httpx.MockTransport(fake.handler)), NvdCves.allowed_hosts, attempts=1
        )
    )
    seen: list[str] = []
    with pytest.raises(FeedHTTPError):
        async for item in NvdCves(sleep=lambda _: _no_wait()).fetch(ctx):
            seen.append(str(item.source_id))
    assert len(seen) == 4
    assert ctx.progress == {"walk": {"index": 4, "started": NOW.isoformat()}}

    fake.fail.clear()
    later = NOW + timedelta(hours=3)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(nvd_source, "utcnow", lambda: later)
        resumed, items, _ = await run(fake, ctx.progress)
    assert fake.starts()[-1:] == [4] and ids(items) == ["CVE-2025-2707"]
    # The next window starts with the walk: what changed while it ran comes with it.
    assert resumed.cursor == {"since": (NOW - timedelta(hours=1)).isoformat()}


async def _no_wait() -> None:
    return None


async def test_later_runs_read_what_changed_since_the_last_one() -> None:
    since = NOW - timedelta(hours=3)
    fake = FakeNvd(
        [changed("CVE-2026-1001", NOW - timedelta(days=1)), changed("CVE-2026-1002", NOW - timedelta(hours=2))]
    )
    ctx, items, _ = await run(fake, {"since": since.isoformat()})
    assert ids(items) == ["CVE-2026-1002"]
    (request,) = fake.requests
    assert request.url.params["lastModStartDate"] == "2026-10-26T17:00:00.000+00:00"
    assert request.url.params["lastModEndDate"] == "2026-10-26T20:00:00.000+00:00"
    assert ctx.progress is None  # a window is read again as a whole after a failure
    assert ctx.cursor == {"since": "2026-10-26T19:00:00+00:00"}


async def test_pages_of_a_window_overlap_so_a_change_while_reading_loses_nothing() -> None:
    window = [changed(f"CVE-2026-10{n:02d}", NOW - timedelta(minutes=30)) for n in range(1, 8)]
    fake = FakeNvd(window)

    def touch_the_first(index: int) -> None:
        if index == 0:  # changed again after the first page: it leaves the window, the rest move up
            fake.records[0]["cve"]["lastModified"] = api_time(NOW + timedelta(minutes=1))[:23]

    fake.after_page = touch_the_first
    _, items, _ = await run(fake, {"since": (NOW - timedelta(hours=2)).isoformat()})
    assert ids(items) == [f"CVE-2026-10{n:02d}" for n in range(1, 8)]  # each once


async def test_after_a_long_gap_the_whole_list_is_walked() -> None:
    fake = FakeNvd([PAN_OS])
    ctx, items, _ = await run(fake, {"since": (NOW - timedelta(days=31)).isoformat()})
    assert ids(items) == ["CVE-2024-3400"]
    assert "lastModStartDate" not in fake.requests[0].url.params
    assert ctx.progress is not None


async def test_the_key_goes_to_nvd_and_allows_shorter_pauses() -> None:
    fake = FakeNvd([PAN_OS, LOG4J, FIREFOX_ON_WINDOWS])
    _, _, pauses = await run(fake, nvd_api_key="nvd-test-key")
    assert {r.headers.get("apikey") for r in fake.requests} == {"nvd-test-key"}
    assert pauses == [0.7]


async def test_without_a_key_no_key_is_sent() -> None:
    fake = FakeNvd([PAN_OS])
    await run(fake)
    assert "apikey" not in fake.requests[0].headers


async def test_an_answer_that_is_no_list_of_cves_fails_the_run() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"message": "Invalid parameters"})

    ctx = FetchContext(
        client=FeedClient(httpx.AsyncClient(transport=httpx.MockTransport(handler)), NvdCves.allowed_hosts)
    )
    with pytest.raises(FeedFormatError, match="no list of CVEs"):
        [item async for item in NvdCves().fetch(ctx)]


async def test_an_empty_page_before_the_end_fails_the_run() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = {"resultsPerPage": 0, "startIndex": 0, "totalResults": 9, "vulnerabilities": []}
        return httpx.Response(200, json=body)

    ctx = FetchContext(
        client=FeedClient(httpx.AsyncClient(transport=httpx.MockTransport(handler)), NvdCves.allowed_hosts)
    )
    with pytest.raises(FeedFormatError, match="no records at 0 of 9"):
        [item async for item in NvdCves().fetch(ctx)]


async def test_records_without_a_valid_id_are_problems() -> None:
    broken = record("CVE-2026-1003")
    broken["cve"]["id"] = "NOT-A-CVE"
    fake = FakeNvd([PAN_OS, broken])
    _, items, _ = await run(fake)
    problems = [item for item in items if isinstance(item, RecordProblem)]
    assert ids(items) == ["CVE-2024-3400"]
    assert [(p.source_id, p.error) for p in problems] == [("NOT-A-CVE", "record without a valid CVE ID")]


# --- the normaliser -----------------------------------------------------------------


def test_nvds_own_metrics() -> None:
    assert parse_nvd(trim(LOG4J["cve"])).metrics == [
        Metric("nvd", "3.1", 10.0, "CRITICAL", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
        Metric("nvd", "2.0", 9.3, "HIGH", "AV:N/AC:M/Au:N/C:C/I:C/A:C"),
    ]
    # Not the CNA's, even where the record still carries it.
    assert parse_nvd(DEFERRED["cve"]).metrics == []
    assert parse_nvd(DEFERRED["cve"]).status == "Deferred"


def test_configurations_become_cpe_entries_with_the_systems_they_run_on() -> None:
    (firefox,) = parse_nvd(trim(FIREFOX_ON_WINDOWS["cve"])).affected
    assert (firefox["feed"], firefox["origin"], firefox["key_type"], firefox["key"]) == (
        "nvd",
        "nvd",
        "cpe",
        "mozilla:firefox",
    )
    assert firefox["platforms"] == ["windows"]
    assert firefox["ranges"] == [
        {"status": "affected", "scheme": "generic", "last_affected": "2.0.0.4"},
        {"status": "affected", "scheme": "generic", "exact": "0.8"},
    ]
    rows = {row["key"]: row for row in parse_nvd(trim(LOG4J["cve"])).affected}
    assert sorted(rows) == ["apache:log4j", "siemens:6bk1602-0aa12-0tp0_firmware"]
    assert rows["siemens:6bk1602-0aa12-0tp0_firmware"]["platforms"] == []  # hardware is no system
    assert rows["apache:log4j"]["vendor"] == "apache" and rows["apache:log4j"]["product"] == "log4j"


def test_a_rejected_record_brings_nothing() -> None:
    rejected = parse_nvd(trim(REJECTED["cve"]))
    assert (rejected.status, rejected.metrics, rejected.affected) == ("Rejected", [], [])


@pytest.mark.parametrize("payload", [None, [], {"id": "CVE-24-1"}, {"vulnStatus": "Analyzed"}])
def test_unusable_records_are_refused(payload: object) -> None:
    with pytest.raises(NvdError):
        parse_nvd(payload)


def test_systems_from_cpe_names() -> None:
    assert families("windows 2000") == {"windows"}
    assert families("mac os x", "iphone os") == {"macos", "ios"}
    assert families("solaris") == {"unix"}
    # A statement for Unix applies to Linux and macOS, never to Windows.
    assert applies(frozenset({"unix"}), "linux") and applies(frozenset({"unix"}), "macos")
    assert not applies(frozenset({"unix"}), "windows")
    assert not applies(frozenset({"windows"}), "linux")

"""Rapid7's vulnerability content: the feed, through a fake pyR7ivm client, and its rows."""

from __future__ import annotations

from collections.abc import Callable
from datetime import date
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from bgk_vuln_radar.normalize.simple import RecordError, rapid7_check, rapid7_row
from bgk_vuln_radar.sources.base import FeedRecord, FetchContext, RecordProblem
from bgk_vuln_radar.sources.http import FeedClient
from bgk_vuln_radar.sources.rapid7_content import Rapid7Content
from rapid7_api import FakeInsightVM

from conftest import make_settings

# Shaped like the API's records (probe of 2026-10-25), shortened.
LOG4J = {
    "id": "amazon-linux-ami-2-cve-2021-44228",
    "title": "Amazon Linux AMI 2: CVE-2021-44228: Security patch for log4j (ALAS-2021-1731)",
    "added": "2022-07-04T00:00:00Z",
    "modified": "2026-10-24T00:00:00Z",
    "published": "2021-12-10T00:00:00Z",
    "categories": "Amazon,Amazon Linux AMI 2,CISA KEV,Exploited in the Wild,Rapid7 Critical",
    "cves": "CVE-2021-44228",
    "severity": "Critical",
    "severity_score": 10,
    "cvss_v3_score": 10.0,
    "cvss_v3_vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "description": "Apache Log4j2 2.0-beta9 through 2.15.0 ... (long)",
    "references": "...",
    "links": [{"href": "https://example.org"}],
    "exploits": [
        {
            "description": "The Ubiquiti UniFi Network Application ... (long)",
            "id": "exploit/multi/http/ubiquiti_unifi_log4shell",
            "name": "UniFi Network Application Unauthenticated JNDI Injection RCE (via Log4Shell)",
            "rank": "excellent",
            "skill_level": "novice",
            "source": "metasploit",
        },
        {
            "description": "...",
            "id": "50592",
            "name": "Apache Log4j 2 - RCE",
            "rank": "average",
            "skill_level": "expert",
            "source": "exploitdb",
        },
    ],
}
WINDOWS = {
    "id": "msft-cve-2025-59230",
    "title": "Microsoft Windows: CVE-2025-59230: Windows Remote Access Connection Manager EoP",
    "added": "2025-10-14T00:00:00Z",
    "modified": "2026-10-25T00:00:00Z",
    "published": "2025-10-14T00:00:00Z",
    "categories": "Microsoft,Microsoft Windows,CISA KEV",
    "cves": "CVE-2025-59230, cve-2025-59231,not-a-cve",
    "severity": "Severe",
    "cvss_v3_score": 0.0,
    "cvss_v3_vector": "",
    "exploits": [],
}


def context(**kwargs: Any) -> FetchContext:
    settings = make_settings(rapid7_api_key=SecretStr("the-key"))
    client = FeedClient(httpx.AsyncClient(), frozenset())
    return FetchContext(client=client, settings=settings, **kwargs)


async def collect(ctx: FetchContext, records: list[Any]) -> list[FeedRecord | RecordProblem]:
    FakeInsightVM.reset(records)
    return [item async for item in Rapid7Content(client=FakeInsightVM).fetch(ctx)]


def catalog(
    days: dict[str, int], *, published: Callable[[int], str | None] = lambda n: "2025-10-14", withheld: int = 0
) -> list[Any]:
    """Definitions modified on each day (``{"2026-10-20": 3}``), the n-th of a day published on ``published(n)``;
    the first ``withheld`` of each day are counted by the API and never delivered."""
    return [
        {
            **WINDOWS,
            "id": f"check-{day}-{n:03d}",
            "modified": f"{day}T00:00:00Z",
            "published": f"{published(n)}T00:00:00Z" if published(n) else None,
            "_withheld": n < withheld,
        }
        for day, count in days.items()
        for n in range(count)
    ]


def names(items: list[FeedRecord | RecordProblem]) -> set[str]:
    return {item.source_id for item in items if isinstance(item, FeedRecord)}


def problems(items: list[FeedRecord | RecordProblem]) -> list[str]:
    return [item.error for item in items if isinstance(item, RecordProblem)]


@pytest.fixture
def small(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pages of 2 and slices of up to 5, so that a few definitions make many."""
    monkeypatch.setattr("bgk_vuln_radar.sources.rapid7_content.PAGE", 2)
    monkeypatch.setattr("bgk_vuln_radar.sources.rapid7_content.MAX_SLICE", 5)


async def test_the_first_run_reads_the_whole_catalog_and_keeps_only_what_is_used() -> None:
    ctx = context()
    broken = {"title": "no id", "modified": "2026-10-24T00:00:00Z"}
    items = await collect(ctx, [LOG4J, WINDOWS, broken])
    records = [item for item in items if isinstance(item, FeedRecord)]
    assert [record.source_id for record in records] == ["amazon-linux-ami-2-cve-2021-44228", "msft-cve-2025-59230"]
    payload = records[0].payload
    assert "description" not in payload and "links" not in payload and "references" not in payload
    assert payload["exploits"][0] == {
        "source": "metasploit",
        "id": "exploit/multi/http/ubiquiti_unifi_log4shell",
        "name": "UniFi Network Application Unauthenticated JNDI Injection RCE (via Log4Shell)",
        "rank": "excellent",
        "skill_level": "novice",
    }
    assert records[0].modified_at is not None and records[0].modified_at.date() == date(2026, 10, 24)
    assert problems(items) == ["a vulnerability definition without an ID"]  # delivered, so not withheld
    calls = FakeInsightVM.calls
    assert calls[0] == "key the-key eu bgk-vuln-radar" and calls[-1] == "close"
    assert calls[1].startswith("page 0 of 1: modified > 1989-12-31T12:00:00Z && modified < ")  # counted
    assert calls[2].startswith("page 0 of 500: modified > 1989-12-31T12:00:00Z")  # fetched
    assert date.fromisoformat(ctx.cursor["complete_through"])  # the day of this run


async def test_slices_are_halved_until_they_can_be_read_by_page_number(small: None) -> None:
    days = {"2019-03-01": 4, "2024-06-30": 5, "2026-10-20": 3, "2026-10-21": 4, "2026-10-24": 2}
    ctx = context()
    items = await collect(ctx, catalog(days))
    assert names(items) == {record["id"] for record in catalog(days)} and not problems(items)
    assert not [call for call in FakeInsightVM.calls if call.startswith("walk")]
    assert ctx.cursor.get("complete_through")


async def test_pages_after_an_empty_one_are_read_and_what_is_withheld_is_reported(small: None) -> None:
    """Rapid7 counts definitions it never returns; a page of nothing else comes back empty."""
    ctx = context()
    items = await collect(ctx, catalog({"2022-07-18": 5}, withheld=2) + catalog({"2026-10-20": 3}))
    assert names(items) == {"check-2022-07-18-002", "check-2022-07-18-003", "check-2022-07-18-004"} | {
        f"check-2026-10-20-{n:03d}" for n in range(3)
    }
    (problem,) = problems(items)
    prefix = "Rapid7 counts 8 definitions and delivered 6; not delivered: 2 modified "
    assert problem.startswith(prefix)
    first, last = problem.removeprefix(prefix).split(" to ")  # the slice they were in
    assert first <= "2022-07-18" <= last
    assert ctx.cursor.get("complete_through")  # no retry would fetch them


async def test_a_day_with_more_than_one_slice_is_sliced_by_publication_date(small: None) -> None:
    ctx = context()
    days = {"2026-10-20": 9, "2026-10-22": 2}  # a bulk edit on the 20th
    items = await collect(ctx, catalog(days, published=lambda n: f"{2015 + n}-05-01"))
    assert len(names(items)) == 11 and not problems(items)
    assert any("published > " in call for call in FakeInsightVM.calls)
    assert not [call for call in FakeInsightVM.calls if call.startswith("walk")]


async def test_definitions_of_such_a_day_without_a_publication_date_come_with_a_walk_over_the_day(
    small: None,
) -> None:
    ctx = context()
    days = {"2026-10-20": 9}
    items = await collect(ctx, catalog(days, published=lambda n: f"{2015 + n}-05-01" if n < 6 else None))
    assert len(names(items)) == 9 and not problems(items)
    assert [call for call in FakeInsightVM.calls if call.startswith("walk")] == [
        "walk: modified > 2026-10-19T12:00:00Z && modified < 2026-10-20T12:00:00Z"
    ]


async def test_definitions_outside_the_slices_are_reported() -> None:
    ctx = context()
    items = await collect(ctx, [LOG4J, {**WINDOWS, "modified": None}])
    (problem,) = problems(items)
    assert problem.startswith("the catalog holds 2 definitions, 1 of them modified 1990-01-01 to ")


async def test_later_runs_read_the_changes_since_two_days_before_the_last_run() -> None:
    ctx = context(cursor={"complete_through": "2026-10-25"})
    await collect(ctx, [WINDOWS])
    assert FakeInsightVM.calls[1].startswith("page 0 of 1: modified > 2026-10-22T12:00:00Z && modified < ")
    assert len([call for call in FakeInsightVM.calls if call.startswith("page")]) == 2  # counted, fetched


async def test_without_a_key_the_run_fails() -> None:
    ctx = FetchContext(client=FeedClient(httpx.AsyncClient(), frozenset()), settings=make_settings())
    with pytest.raises(RuntimeError, match="no Rapid7 API key"):
        await collect(ctx, [])


def test_rows_name_cves_categories_and_public_exploits() -> None:
    row, cves = rapid7_row("amazon-linux-ami-2-cve-2021-44228", LOG4J)
    assert cves == ["CVE-2021-44228"]
    assert row["added"] == date(2022, 7, 4) and row["severity"] == "Critical" and row["cvss_v3_score"] == 10.0
    assert "CISA KEV" in row["categories"] and "Exploited in the Wild" in row["categories"]
    assert [(e["source"], e["id"]) for e in row["exploits"]] == [
        ("metasploit", "exploit/multi/http/ubiquiti_unifi_log4shell"),
        ("exploitdb", "50592"),
    ]
    windows, cves = rapid7_row("msft-cve-2025-59230", WINDOWS)
    assert cves == ["CVE-2025-59230", "CVE-2025-59231"]  # cleaned up; "not-a-cve" dropped
    assert windows["cvss_v3_score"] is None  # 0.0 without a vector is no score
    assert windows["exploits"] == []
    with pytest.raises(RecordError):
        rapid7_row("another-id", WINDOWS)


async def test_a_cursor_from_before_slicing_means_reading_everything_again() -> None:
    ctx = context(cursor={"modified_since": "2026-10-25"})  # left by a run whose read ended early
    await collect(ctx, [WINDOWS])
    assert FakeInsightVM.calls[1].startswith("page 0 of 1: modified > 1989-12-31T12:00:00Z")
    assert set(ctx.cursor) == {"complete_through"}


def test_cves_are_found_whatever_separates_them_and_however_many() -> None:
    many = ", ".join(f"CVE-2022-{n:05d}" for n in range(21000, 21400))  # 5,600 characters, log4j last
    record = {**WINDOWS, "cves": f"CVE-2021-45046 CVE-2021-45105;cve-2021-4104\n{many}, CVE-2021-44228"}
    _, cves = rapid7_row("msft-cve-2025-59230", record)
    assert {"CVE-2021-45046", "CVE-2021-45105", "CVE-2021-4104", "CVE-2021-44228", "CVE-2022-21399"} <= set(cves)
    assert len(cves) == 404


def test_lists_of_unaffected_cves_are_no_checks() -> None:
    assert rapid7_check("ubuntu-cve-2024-6387", ["CVE-2024-6387"])
    assert not rapid7_check("linuxrpm-rhsa-rhel9-family-unaffected-vulns", ["CVE-2024-6387"])
    hundreds = [f"CVE-2026-{n:05d}" for n in range(10000, 10400)]  # Oracle's patch updates name hundreds
    assert rapid7_check("oracle-database-cpu-oct-2026", hundreds)
    assert not rapid7_check("another-list", [f"CVE-2026-{n:05d}" for n in range(10000, 12001)])

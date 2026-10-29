"""The CVE List V5 connector: which archives a run loads, and what it makes of them."""

from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from bgk_vuln_radar.sources.base import FeedFormatError, FeedRecord, FetchContext, RecordProblem
from bgk_vuln_radar.sources.cvelist import CveListV5, Release, parse_releases, plan
from bgk_vuln_radar.sources.http import FeedClient
from cvelist_feed import EOD, TODAY, FakeGitHub, baseline, cve, delta, release, tag, zip_bytes

from conftest import make_settings


async def run(
    github: FakeGitHub, staging: Path, cursor: dict[str, Any] | None = None, etag: str | None = None, **settings: Any
) -> tuple[FetchContext, list[FeedRecord | RecordProblem]]:
    http = httpx.AsyncClient(transport=httpx.MockTransport(github.handler))
    client = FeedClient(http, CveListV5.allowed_hosts, auth_headers=CveListV5.auth_headers(make_settings(**settings)))
    ctx = FetchContext(client=client, cursor=cursor or {}, etag=etag, staging_dir=staging)
    items = [item async for item in CveListV5().fetch(ctx)]
    return ctx, items


def ids(items: list[FeedRecord | RecordProblem]) -> list[str | None]:
    return [item.source_id for item in items if isinstance(item, FeedRecord)]


def files(directory: Path) -> list[str]:
    return sorted(p.name for p in directory.iterdir())


# --- which archives -------------------------------------------------------------


def releases(*spec: tuple[date, int]) -> list[Release]:
    return parse_releases([release(day, hour) for day, hour in spec])


def test_release_list_is_parsed_and_sorted() -> None:
    doc = [release(TODAY, 5), release(TODAY - timedelta(days=1), EOD), {"tag_name": "v1.0"}, release(TODAY, 4)]
    doc.append({**release(TODAY, 3), "assets": [{"name": "x.zip", "browser_download_url": "https://evil.example/x"}]})
    parsed = parse_releases(doc)
    assert [(r.day, r.hour) for r in parsed] == [(TODAY - timedelta(days=1), EOD), (TODAY, 4), (TODAY, 5)]
    with pytest.raises(FeedFormatError):
        parse_releases({"message": "API rate limit exceeded"})


YESTERDAY = TODAY - timedelta(days=1)
LIST = [(YESTERDAY, 14), (YESTERDAY, 15), (YESTERDAY, EOD), (TODAY, 0), (TODAY, 4), (TODAY, 5)]


@pytest.mark.parametrize(
    ("cursor", "expected"),
    [
        ({}, ("baseline", [tag(TODAY, 5)])),
        ({"release": tag(TODAY, 4), "day": str(TODAY)}, (None, [tag(TODAY, 5)])),
        ({"release": tag(YESTERDAY, 14), "day": str(YESTERDAY)}, (None, [tag(YESTERDAY, EOD), tag(TODAY, 5)])),
        ({"release": tag(YESTERDAY, EOD), "day": str(YESTERDAY)}, (None, [tag(TODAY, 5)])),
        ({"release": "old", "day": str(TODAY - timedelta(days=9))}, ("baseline", [tag(TODAY, 5)])),
    ],
)
def test_plan(cursor: dict[str, Any], expected: tuple[str | None, list[str]]) -> None:
    base, deltas = plan(releases(*LIST), cursor, baseline_after=3)
    assert ("baseline" if base else None, [r.tag for r in deltas]) == expected


def test_plan_without_end_of_day_delta_falls_back_to_the_baseline() -> None:
    listing = releases((YESTERDAY, 14), (YESTERDAY, 15), (TODAY, 0))
    base, deltas = plan(listing, {"release": tag(YESTERDAY, 14), "day": str(YESTERDAY)}, baseline_after=3)
    assert base is not None and [r.tag for r in deltas] == [tag(TODAY, 0)]


# --- runs -----------------------------------------------------------------------


async def test_first_run_loads_the_baseline_then_todays_delta(tmp_path: Path) -> None:
    github = FakeGitHub([release(TODAY, 1), release(TODAY, 0)])
    github.serve(TODAY, 1, baseline(cve("CVE-2026-1000"), cve("CVE-2026-1001")), kind="baseline")
    github.serve(TODAY, 1, delta(cve("CVE-2026-1001", "2026-10-25T00:30:00Z"), cve("CVE-2026-1002")))
    (tmp_path / "cvelist-crashed-run.zip").write_bytes(b"left over")

    ctx, items = await run(github, tmp_path)
    assert ids(items) == ["CVE-2026-1000", "CVE-2026-1001", "CVE-2026-1001", "CVE-2026-1002"]
    assert github.downloaded() == [f"{TODAY}_baseline.zip.zip", f"{TODAY}_delta_CVEs_at_0100Z.zip"]
    assert ctx.cursor == {"release": tag(TODAY, 1), "day": str(TODAY)} and ctx.etag == '"2"'
    record = next(i for i in items if isinstance(i, FeedRecord) and i.source_id == "CVE-2026-1002")
    assert record.modified_at is not None and record.modified_at.isoformat() == "2026-10-25T01:00:00+00:00"
    assert files(tmp_path) == []  # downloads, the inner archive and the leftover are gone


async def test_hourly_runs_take_only_the_latest_delta(tmp_path: Path) -> None:
    github = FakeGitHub([release(TODAY, 5), release(TODAY, 4)])
    github.serve(TODAY, 5, delta(cve("CVE-2026-1003")))
    _, items = await run(github, tmp_path, {"release": tag(TODAY, 4), "day": str(TODAY)})
    assert ids(items) == ["CVE-2026-1003"] and github.downloaded() == [f"{TODAY}_delta_CVEs_at_0500Z.zip"]


async def test_a_new_day_finishes_the_old_one_first(tmp_path: Path) -> None:
    github = FakeGitHub([release(TODAY, 0), release(YESTERDAY, EOD), release(YESTERDAY, 23)])
    github.serve(YESTERDAY, EOD, delta(cve("CVE-2026-0999")))
    github.serve(TODAY, 0, delta())
    ctx, items = await run(github, tmp_path, {"release": tag(YESTERDAY, 23), "day": str(YESTERDAY)})
    assert ids(items) == ["CVE-2026-0999"]
    assert ctx.cursor["release"] == tag(TODAY, 0)


async def test_nothing_new(tmp_path: Path) -> None:
    github = FakeGitHub([release(TODAY, 5)])
    ctx, items = await run(github, tmp_path, {"release": tag(TODAY, 5), "day": str(TODAY)})
    assert ctx.not_modified and items == [] and github.downloaded() == []
    ctx, items = await run(github, tmp_path, {"release": tag(TODAY, 5), "day": str(TODAY)}, etag=github.etag)
    assert ctx.not_modified and items == []


async def test_bad_members_become_problems(tmp_path: Path) -> None:
    github = FakeGitHub([release(TODAY, 5)])
    github.serve(
        TODAY,
        5,
        zip_bytes(
            {
                "deltaCves/CVE-2026-2000.json": b"{not json",
                "deltaCves/CVE-2026-2001.json": json.dumps(cve("CVE-2026-9999")).encode(),
                "deltaCves/CVE-2026-2002.json": json.dumps(cve("CVE-2026-2002")).encode(),
                "deltaCves/readme.txt": b"ignored",
            }
        ),
    )
    _, items = await run(github, tmp_path, {"release": tag(TODAY, 4), "day": str(TODAY)})
    problems = [i for i in items if isinstance(i, RecordProblem)]
    assert ids(items) == ["CVE-2026-2002"]
    assert [(p.source_id, p.error.split(":")[0]) for p in problems] == [
        ("CVE-2026-2000", "not JSON"),
        ("CVE-2026-2001", "cveId 'CVE-2026-9999' does not match the file name deltaCves/CVE-2026-2001.json"),
    ]


async def test_the_token_goes_to_the_api_only(tmp_path: Path) -> None:
    github = FakeGitHub([release(TODAY, 5)])
    github.serve(TODAY, 5, delta())
    await run(github, tmp_path, {"release": tag(TODAY, 4), "day": str(TODAY)}, github_token="ghp_test")
    auth = {(r.url.host, r.headers.get("authorization")) for r in github.requests}
    assert auth == {
        ("api.github.com", "Bearer ghp_test"),
        ("github.com", None),
        ("release-assets.githubusercontent.com", None),
    }


async def test_a_broken_archive_fails_the_run_and_leaves_nothing(tmp_path: Path) -> None:
    github = FakeGitHub([release(TODAY, 5)])
    github.serve(TODAY, 5, b"this is no zip")
    with pytest.raises(FeedFormatError, match="not a valid ZIP"):
        await run(github, tmp_path, {"release": tag(TODAY, 4), "day": str(TODAY)})
    assert files(tmp_path) == []

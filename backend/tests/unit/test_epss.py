"""The EPSS connector: the daily CSV, its score date as the cursor, and damaged files."""

from __future__ import annotations

import gzip
from typing import Any

import httpx
import pytest

from bgk_vuln_radar.sources.base import FeedFormatError, FeedRecord, FetchContext, RecordProblem
from bgk_vuln_radar.sources.epss import Epss, gunzip, parse_header
from bgk_vuln_radar.sources.http import FeedClient

HEADER = "#model_version:v2026.06.15,score_date:2026-10-24T12:03:08Z\ncve,epss,percentile\n"


def csv_gz(rows: str, header: str = HEADER) -> bytes:
    return gzip.compress((header + rows).encode())


def serving(body: bytes) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("-current.csv.gz"):
            return httpx.Response(302, headers={"Location": "epss_scores-2026-10-24.csv.gz"})
        return httpx.Response(200, content=body, headers={"ETag": '"e1"'})

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def run(
    body: bytes, cursor: dict[str, Any] | None = None
) -> tuple[FetchContext, list[FeedRecord | RecordProblem]]:
    ctx = FetchContext(client=FeedClient(serving(body), Epss.allowed_hosts), cursor=cursor or {})
    return ctx, [item async for item in Epss().fetch(ctx)]


async def test_scores_become_records() -> None:
    ctx, items = await run(csv_gz("CVE-1999-0001,0.04753,0.9186\nCVE-2024-3400,0.94,0.999\n"))
    records = [i for i in items if isinstance(i, FeedRecord)]
    assert [(r.source_id, r.payload) for r in records] == [
        ("CVE-1999-0001", {"epss": 0.04753, "percentile": 0.9186}),
        ("CVE-2024-3400", {"epss": 0.94, "percentile": 0.999}),
    ]
    assert records[0].modified_at is not None and records[0].modified_at.isoformat() == "2026-10-24T12:03:08+00:00"
    assert ctx.cursor == {"score_date": "2026-10-24T12:03:08Z", "model_version": "v2026.06.15", "count": 2}
    assert ctx.etag == '"e1"'


async def test_the_same_score_date_is_not_read_again() -> None:
    ctx, items = await run(csv_gz("CVE-1999-0001,0.1,0.5\n"), {"score_date": "2026-10-24T12:03:08Z", "count": 1})
    assert ctx.not_modified and items == []


async def test_bad_rows_are_problems() -> None:
    _, items = await run(csv_gz("CVE-1999-0001,0.1,0.5\nnot-a-cve,0.1,0.5\nCVE-1999-0002,x,0.5\nCVE-1999-0003,2,0.5\n"))
    assert [i.source_id for i in items if isinstance(i, FeedRecord)] == ["CVE-1999-0001"]
    assert [i.error for i in items if isinstance(i, RecordProblem)] == [
        "not a CVE row",
        "EPSS values are not numbers",
        "EPSS values out of range",
    ]


@pytest.mark.parametrize(
    ("body", "cursor", "message"),
    [
        (csv_gz("CVE-1999-0001,0.1,0.5\n"), {"count": 100}, "shrank"),
        (csv_gz("x\n", header="cve,epss,percentile\n"), {}, "score date"),
        (csv_gz("CVE-1999-0001,0.1,0.5\n", header="#score_date:2026-10-24\ncve,score\n"), {}, "columns"),
        (b"plain text", {}, "gzip"),
    ],
)
async def test_damaged_files_fail_the_run(body: bytes, cursor: dict[str, Any], message: str) -> None:
    with pytest.raises(FeedFormatError, match=message):
        await run(body, cursor)


def test_gunzip_limits_the_output() -> None:
    bomb = gzip.compress(b"0" * 1_000_000)
    with pytest.raises(FeedFormatError, match="more than"):
        gunzip(bomb, 10_000)
    with pytest.raises(FeedFormatError, match="truncated"):
        gunzip(bomb[: len(bomb) // 2], 2_000_000)
    assert gunzip(gzip.compress(b"ok"), 10) == b"ok"


def test_header_fields() -> None:
    assert parse_header("#model_version:v1,score_date:2026-10-24T12:03:08Z") == {
        "model_version": "v1",
        "score_date": "2026-10-24T12:03:08Z",
    }

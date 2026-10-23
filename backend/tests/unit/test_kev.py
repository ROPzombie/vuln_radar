from __future__ import annotations

import json
from collections.abc import Callable

import httpx
import pytest

from bgk_vuln_radar.sources.base import FeedFormatError, FeedRecord, FetchContext, RecordProblem
from bgk_vuln_radar.sources.http import FeedClient
from bgk_vuln_radar.sources.kev import CisaKev

from conftest import FIXTURES

SAMPLE = (FIXTURES / "kev_sample.json").read_bytes()


def context(handler: Callable[[httpx.Request], httpx.Response], **kwargs: object) -> FetchContext:
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return FetchContext(client=FeedClient(http, CisaKev.allowed_hosts), **kwargs)  # type: ignore[arg-type]


async def collect(ctx: FetchContext) -> list[FeedRecord | RecordProblem]:
    return [item async for item in CisaKev().fetch(ctx)]


async def test_entries_become_records_and_bad_ones_are_quarantined() -> None:
    ctx = context(lambda r: httpx.Response(200, content=SAMPLE, headers={"ETag": '"kev-1"'}))
    items = await collect(ctx)
    records = [i for i in items if isinstance(i, FeedRecord)]
    problems = [i for i in items if isinstance(i, RecordProblem)]
    assert [r.source_id for r in records] == ["CVE-2021-44228", "CVE-2023-4966", "CVE-2024-3400"]
    assert records[0].payload["product"] == "Log4j2"
    assert records[0].modified_at is not None and records[0].modified_at.isoformat().startswith("2021-12-10")
    assert len(problems) == 1 and "cveID" in problems[0].error
    assert ctx.etag == '"kev-1"'
    assert ctx.cursor["count"] == 4


async def test_unchanged_catalog() -> None:
    ctx = context(lambda r: httpx.Response(304), etag='"kev-1"')
    assert await collect(ctx) == []
    assert ctx.not_modified


async def test_shrunken_catalog_is_refused() -> None:
    ctx = context(lambda r: httpx.Response(200, content=SAMPLE), cursor={"count": 100})
    with pytest.raises(FeedFormatError, match="shrank"):
        await collect(ctx)


@pytest.mark.parametrize("body", [b"<html>maintenance</html>", json.dumps({"vulnerabilities": "nope"}).encode()])
async def test_unexpected_content_fails_the_run(body: bytes) -> None:
    ctx = context(lambda r: httpx.Response(200, content=body))
    with pytest.raises(FeedFormatError):
        await collect(ctx)


@pytest.mark.live
async def test_live_catalog() -> None:
    """Against the real feed: run with --live."""
    async with httpx.AsyncClient(timeout=60, trust_env=True) as http:
        ctx = FetchContext(client=FeedClient(http, CisaKev.allowed_hosts))
        items = await collect(ctx)
    assert sum(isinstance(i, FeedRecord) for i in items) > 1000

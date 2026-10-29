"""Metasploit's module metadata and Rapid7's blog: from the feeds to records, and from records to rows."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, date, datetime

import httpx
import pytest

from bgk_vuln_radar.matching.priority import Facts, priority
from bgk_vuln_radar.normalize.simple import RecordError, metasploit_row, rapid7_post_row
from bgk_vuln_radar.sources.base import Connector, FeedFormatError, FeedRecord, FetchContext, RecordProblem
from bgk_vuln_radar.sources.http import FeedClient
from bgk_vuln_radar.sources.metasploit import MetasploitModules
from bgk_vuln_radar.sources.rapid7_blog import Rapid7Blog

from conftest import FIXTURES

#: Trimmed from the real files of 2026-10-26.
MODULES = (FIXTURES / "metasploit_modules_sample.json").read_bytes()
BLOG = (FIXTURES / "rapid7_blog_sample.xml").read_bytes()


def context(
    connector: type[Connector], handler: Callable[[httpx.Request], httpx.Response], **kwargs: object
) -> FetchContext:
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return FetchContext(client=FeedClient(http, connector.allowed_hosts), **kwargs)  # type: ignore[arg-type]


async def collect(connector: Connector, ctx: FetchContext) -> list[FeedRecord | RecordProblem]:
    return [item async for item in connector.fetch(ctx)]


async def test_modules_that_name_cves_become_records() -> None:
    ctx = context(MetasploitModules, lambda r: httpx.Response(200, content=MODULES, headers={"ETag": '"msf-1"'}))
    items = await collect(MetasploitModules(), ctx)
    records = {i.source_id: i for i in items if isinstance(i, FeedRecord)}
    problems = [i for i in items if isinstance(i, RecordProblem)]
    # Not: the Apple TV module (no CVE). The entry without a full name is a problem.
    assert sorted(records) == [
        "auxiliary/scanner/http/log4shell_scanner",
        "exploit/windows/smb/ms17_010_eternalblue",
        "post/android/local/koffee",
    ]
    assert [p.error for p in problems] == ["module without a valid full name"]
    eternalblue = records["exploit/windows/smb/ms17_010_eternalblue"]
    assert eternalblue.payload["cves"][:2] == ["CVE-2017-0143", "CVE-2017-0144"]
    assert (eternalblue.payload["type"], eternalblue.payload["rank"], eternalblue.payload["check"]) == (
        "exploit",
        200,
        True,
    )
    assert "description" not in eternalblue.payload
    assert eternalblue.modified_at == datetime(2025, 6, 6, 12, 39, 33, tzinfo=UTC)
    assert (ctx.etag, ctx.cursor) == ('"msf-1"', {"modules": 3})


async def test_an_unchanged_module_list_is_not_read_again() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["if-none-match"] == '"msf-1"'
        return httpx.Response(304)

    ctx = context(MetasploitModules, handler, etag='"msf-1"')
    assert await collect(MetasploitModules(), ctx) == [] and ctx.not_modified


@pytest.mark.parametrize("body", [b"<html>rate limited</html>", b"[]", json.dumps({}).encode()])
async def test_a_module_list_of_another_shape_fails_the_run(body: bytes) -> None:
    with pytest.raises(FeedFormatError):
        await collect(MetasploitModules(), context(MetasploitModules, lambda r: httpx.Response(200, content=body)))


async def test_a_shrunken_module_list_is_refused() -> None:
    ctx = context(MetasploitModules, lambda r: httpx.Response(200, content=MODULES), cursor={"modules": 3100})
    with pytest.raises(FeedFormatError, match="shrank"):
        await collect(MetasploitModules(), ctx)


def test_module_rows() -> None:
    payload = json.loads(MODULES)["exploit_windows/smb/ms17_010_eternalblue"] | {
        "cves": ["CVE-2017-0144", "cve-2017-0143", "nope"]
    }
    row, cves = metasploit_row("exploit/windows/smb/ms17_010_eternalblue", payload)
    assert cves == ["CVE-2017-0143", "CVE-2017-0144"]
    assert (row["type"], row["rank"], row["check"], row["disclosed"]) == ("exploit", 200, True, date(2017, 3, 14))
    assert row["path"] == "/modules/exploits/windows/smb/ms17_010_eternalblue.rb"
    with pytest.raises(RecordError):
        metasploit_row("payload/x", {"fullname": "payload/x", "type": "payload", "cves": ["CVE-2026-1"]})
    with pytest.raises(RecordError, match="names no CVE"):
        metasploit_row("exploit/x", {"fullname": "exploit/x", "type": "exploit", "cves": []})
    odd, _ = metasploit_row(
        "exploit/x",
        {"fullname": "exploit/x", "type": "exploit", "rank": 9999, "path": "../../etc", "cves": ["CVE-2026-0001"]},
    )
    assert (odd["rank"], odd["path"], odd["check"]) == (0, "", False)


async def test_posts_on_emergent_threats_and_disclosures_become_records() -> None:
    ctx = context(
        Rapid7Blog,
        lambda r: httpx.Response(200, content=BLOG, headers={"Last-Modified": "Mon, 26 Oct 2026 18:18:01 GMT"}),
    )
    records = {i.source_id: i.payload for i in await collect(Rapid7Blog(), ctx) if isinstance(i, FeedRecord)}
    # Not: the Metasploit wrap-up (its CVEs are the modules'), the post on AI agents (no category kept).
    etr = next(p for p in records.values() if p["kind"] == "etr")
    disclosure = next(p for p in records.values() if p["kind"] == "disclosure")
    assert len(records) == 2
    assert etr["title"].startswith("CVE-2026-102764: Critical BeyondTrust")
    assert etr["cves"] == ["CVE-2026-102764", "CVE-2026-1731"]  # the title's and the text's
    assert etr["link"].startswith("https://www.rapid7.com/") and etr["published"].startswith("2026-10-19")
    assert "Emergent Threat Response" in etr["categories"]
    assert disclosure["cves"] == ["CVE-2026-108065"]
    assert ctx.last_modified == "Mon, 26 Oct 2026 18:18:01 GMT"


async def test_an_unchanged_blog_is_not_read_again() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["if-modified-since"] == "Mon, 26 Oct 2026 18:18:01 GMT"
        return httpx.Response(304)

    ctx = context(Rapid7Blog, handler, last_modified="Mon, 26 Oct 2026 18:18:01 GMT")
    assert await collect(Rapid7Blog(), ctx) == [] and ctx.not_modified


@pytest.mark.parametrize(
    "body",
    [
        b"<html><body>maintenance</body></html>",
        b'<?xml version="1.0"?><rss version="2.0"><channel><title>x</title></channel></rss>',
        b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa">]><rss><channel><item>&a;</item></channel></rss>',
    ],
)
async def test_a_blog_feed_of_another_shape_fails_the_run(body: bytes) -> None:
    with pytest.raises(FeedFormatError):
        await collect(Rapid7Blog(), context(Rapid7Blog, lambda r: httpx.Response(200, content=body)))


def test_post_rows_keep_only_links_to_rapid7() -> None:
    payload = {
        "guid": "blt1",
        "title": "CVE-2026-1: something",
        "link": "https://www.rapid7.com/blog/post/etr-cve-2026-1/",
        "published": "2026-10-19T12:00:00+00:00",
        "kind": "etr",
        "categories": ["Emergent Threat Response"],
        "cves": ["CVE-2026-1000"],
    }
    row, cves = rapid7_post_row("blt1", payload)
    assert (row["link"], row["published"], cves) == (
        payload["link"],
        datetime(2026, 10, 19, 12, tzinfo=UTC),
        ["CVE-2026-1000"],
    )
    for link in ("http://www.rapid7.com/x", "https://rapid7.com.evil.example/x", "javascript:alert(1)"):
        assert rapid7_post_row("blt1", payload | {"link": link})[0]["link"] == ""
    with pytest.raises(RecordError):
        rapid7_post_row("blt1", payload | {"kind": "wrapup"})


def test_an_etr_post_makes_a_finding_p2() -> None:
    assert priority("confirmed", Facts(etr=True), "internal") == ("P2", "Rapid7 emergent threat response")
    assert priority("confirmed", Facts(etr=True, exploits=("metasploit",)), "internal") == (
        "P2",
        "public exploit (Metasploit)",
    )
    assert priority("confirmed", Facts(etr=True, kev=True), "internal")[0] == "P1"

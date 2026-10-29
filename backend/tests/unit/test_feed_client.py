from __future__ import annotations

import gzip
from collections.abc import AsyncIterator, Callable
from pathlib import Path

import httpx
import pytest

from bgk_vuln_radar.sources.http import FeedClient, FeedError, FeedHostNotAllowed, FeedHTTPError, FeedTooLarge

ALLOWED = frozenset({"feeds.example", "cdn.feeds.example", "api.feeds.example"})


class Recorder:
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.sleeps: list[float] = []

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)


def make_client(handler: Callable[[httpx.Request], httpx.Response], rec: Recorder, **kwargs: object) -> FeedClient:
    def record(request: httpx.Request) -> httpx.Response:
        rec.requests.append(request)
        return handler(request)

    http = httpx.AsyncClient(transport=httpx.MockTransport(record))
    return FeedClient(http, ALLOWED, sleep=rec.sleep, **kwargs)  # type: ignore[arg-type]


async def test_returns_body_and_validators() -> None:
    rec = Recorder()
    client = make_client(
        lambda r: httpx.Response(200, json={"ok": True}, headers={"ETag": '"v1"', "Last-Modified": "Wed, 21 Oct 2026"}),
        rec,
    )
    response = await client.get("https://feeds.example/kev.json", max_bytes=1000)
    assert response.json() == {"ok": True}
    assert (response.etag, response.last_modified) == ('"v1"', "Wed, 21 Oct 2026")


async def test_conditional_request() -> None:
    rec = Recorder()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("if-none-match") == '"v1"':
            return httpx.Response(304)
        return httpx.Response(200, content=b"{}")

    client = make_client(handler, rec)
    response = await client.get("https://feeds.example/kev.json", max_bytes=1000, etag='"v1"')
    assert response.not_modified and response.content == b""


@pytest.mark.parametrize("url", ["http://feeds.example/x", "https://evil.example/x", "https://feeds.example.evil/x"])
async def test_only_https_to_allowed_hosts(url: str) -> None:
    rec = Recorder()
    client = make_client(lambda r: httpx.Response(200), rec)
    with pytest.raises(FeedHostNotAllowed):
        await client.get(url, max_bytes=1000)
    assert rec.requests == []


async def test_redirect_to_another_host_is_refused() -> None:
    rec = Recorder()
    client = make_client(lambda r: httpx.Response(302, headers={"Location": "https://evil.example/steal"}), rec)
    with pytest.raises(FeedHostNotAllowed):
        await client.get("https://feeds.example/x", max_bytes=1000)
    assert [r.url.host for r in rec.requests] == ["feeds.example"]


async def test_redirect_without_location_fails() -> None:
    rec = Recorder()
    client = make_client(lambda r: httpx.Response(302), rec)
    with pytest.raises(FeedError, match="Location"):
        await client.get("https://feeds.example/x", max_bytes=1000)


async def test_credentials_stay_with_their_host_across_redirects() -> None:
    rec = Recorder()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.feeds.example":
            return httpx.Response(302, headers={"Location": "https://cdn.feeds.example/asset.zip"})
        return httpx.Response(200, content=b"data")

    client = make_client(handler, rec, auth_headers={"api.feeds.example": {"Authorization": "Bearer t0ken"}})
    response = await client.get("https://api.feeds.example/releases/latest", max_bytes=1000)
    assert response.content == b"data"
    assert rec.requests[0].headers.get("authorization") == "Bearer t0ken"
    assert "authorization" not in rec.requests[1].headers


async def test_size_cap_on_declared_length() -> None:
    rec = Recorder()
    client = make_client(lambda r: httpx.Response(200, content=b"x" * 2000), rec)
    with pytest.raises(FeedTooLarge):
        await client.get("https://feeds.example/x", max_bytes=1000)


async def test_size_cap_on_streamed_body_without_length() -> None:
    async def chunks() -> AsyncIterator[bytes]:
        for _ in range(10):
            yield b"x" * 500

    rec = Recorder()
    client = make_client(lambda r: httpx.Response(200, content=chunks()), rec)
    with pytest.raises(FeedTooLarge):
        await client.get("https://feeds.example/x", max_bytes=1000)


async def test_size_cap_applies_after_decompression() -> None:
    bomb = gzip.compress(b"\0" * 1_000_000)  # about 1 KB compressed
    rec = Recorder()
    client = make_client(lambda r: httpx.Response(200, content=bomb, headers={"Content-Encoding": "gzip"}), rec)
    with pytest.raises(FeedTooLarge):
        await client.get("https://feeds.example/x", max_bytes=100_000)


async def test_transient_errors_are_retried_with_retry_after() -> None:
    rec = Recorder()
    answers = iter([httpx.Response(503, headers={"Retry-After": "7"}), httpx.Response(429), httpx.Response(200)])
    client = make_client(lambda r: next(answers), rec)
    response = await client.get("https://feeds.example/x", max_bytes=1000)
    assert response.status == 200
    assert len(rec.requests) == 3
    assert rec.sleeps[0] == 7


async def test_gives_up_after_the_last_attempt() -> None:
    rec = Recorder()
    client = make_client(lambda r: httpx.Response(502), rec, attempts=3)
    with pytest.raises(FeedError):
        await client.get("https://feeds.example/x", max_bytes=1000)
    assert len(rec.requests) == 3


async def test_client_errors_are_not_retried() -> None:
    rec = Recorder()
    client = make_client(lambda r: httpx.Response(404), rec)
    with pytest.raises(FeedHTTPError) as caught:
        await client.get("https://feeds.example/x", max_bytes=1000)
    assert caught.value.status == 404
    assert len(rec.requests) == 1


def files(directory: Path) -> list[Path]:
    return sorted(directory.iterdir())


async def test_download_streams_to_a_file_after_redirects(tmp_path: Path) -> None:
    rec = Recorder()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "feeds.example":
            return httpx.Response(302, headers={"Location": "https://cdn.feeds.example/big.zip"})
        return httpx.Response(200, content=b"z" * 5000, headers={"ETag": '"z1"'})

    download = await make_client(handler, rec).download(
        "https://feeds.example/big.zip", tmp_path / "staging", max_bytes=10_000, prefix="test-", suffix=".zip"
    )
    assert download.path.read_bytes() == b"z" * 5000 and download.size == 5000
    assert download.path.name.startswith("test-") and download.path.suffix == ".zip"
    assert (download.url, download.etag) == ("https://cdn.feeds.example/big.zip", '"z1"')


async def test_download_over_the_cap_leaves_no_file(tmp_path: Path) -> None:
    client = make_client(lambda r: httpx.Response(200, content=b"z" * 5000), Recorder())
    with pytest.raises(FeedTooLarge):
        await client.download("https://feeds.example/big.zip", tmp_path, max_bytes=1000)
    assert files(tmp_path) == []


async def test_download_retries_without_leftovers(tmp_path: Path) -> None:
    answers = iter([httpx.Response(503), httpx.Response(200, content=b"ok")])
    rec = Recorder()
    download = await make_client(lambda r: next(answers), rec).download(
        "https://feeds.example/x", tmp_path, max_bytes=100
    )
    assert files(tmp_path) == [download.path] and len(rec.sleeps) == 1

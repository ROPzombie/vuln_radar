"""HTTP access to vulnerability feeds, with the safety rails every source needs.

- HTTPS only, and only to the hosts a connector declares, redirects included.
  The egress proxy enforces the same allowlist; this is the second fence.
- Response bodies are capped while streaming. The cap applies after
  decompression, so a gzip bomb fails the same way as an oversized file.
- Conditional requests (ETag / Last-Modified) avoid re-downloading unchanged feeds.
- Large files (the CVE List V5 baseline) are streamed to disk, never held in memory.
- Transient failures (connection errors, 429, 5xx) are retried with backoff,
  honouring ``Retry-After``. The job queue retries whole runs on top of this.
- Credentials (e.g. a GitHub token) are attached per host, so a redirect to
  another host never carries them along.
"""

from __future__ import annotations

import asyncio
import json
import os
import random
import tempfile
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
MAX_REDIRECTS = 5
#: Upper bound for a single wait, even if Retry-After asks for more.
MAX_RETRY_WAIT_SECONDS = 120.0


class FeedError(Exception):
    """A feed could not be fetched."""


class FeedTooLarge(FeedError):
    pass


class FeedHostNotAllowed(FeedError):
    pass


class FeedHTTPError(FeedError):
    def __init__(self, url: str, status: int) -> None:
        super().__init__(f"GET {url} answered {status}")
        self.status = status


class _Retryable(Exception):
    def __init__(self, reason: str, retry_after: float | None = None) -> None:
        super().__init__(reason)
        self.retry_after = retry_after


@dataclass(frozen=True, slots=True)
class FeedResponse:
    url: str
    status: int
    content: bytes
    etag: str | None
    last_modified: str | None

    @property
    def not_modified(self) -> bool:
        return self.status == 304

    def json(self) -> Any:
        return json.loads(self.content)


@dataclass(frozen=True, slots=True)
class FeedDownload:
    """A body streamed to a file. The caller deletes ``path`` when done."""

    url: str
    path: Path
    size: int
    etag: str | None
    last_modified: str | None


def create_feed_http_client(user_agent: str) -> httpx.AsyncClient:
    """The shared client for all feeds of one process.

    ``trust_env`` makes it use ``HTTPS_PROXY``/``NO_PROXY``. Redirects are
    followed by :class:`FeedClient`, which checks every hop.
    """
    return httpx.AsyncClient(
        timeout=httpx.Timeout(60.0, connect=10.0, pool=30.0),
        follow_redirects=False,
        trust_env=True,
        headers={"User-Agent": user_agent},
        limits=httpx.Limits(max_connections=10, max_keepalive_connections=5),
    )


def _retry_after(response: httpx.Response) -> float | None:
    value = response.headers.get("retry-after", "")
    return float(value) if value.isdigit() else None


class FeedClient:
    """Feed access for one connector, bound to its allowed hosts."""

    def __init__(
        self,
        http: httpx.AsyncClient,
        allowed_hosts: frozenset[str],
        *,
        auth_headers: Mapping[str, Mapping[str, str]] | None = None,
        attempts: int = 4,
        backoff_seconds: float = 2.0,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._http = http
        self._allowed_hosts = allowed_hosts
        self._auth_headers = auth_headers or {}
        self._attempts = attempts
        self._backoff = backoff_seconds
        self._sleep = sleep

    def _check(self, url: httpx.URL) -> None:
        if url.scheme != "https" or url.host not in self._allowed_hosts:
            raise FeedHostNotAllowed(f"{url.scheme}://{url.host} is not an allowed feed host")

    async def get(
        self,
        url: str,
        *,
        max_bytes: int,
        etag: str | None = None,
        last_modified: str | None = None,
        accept: str = "application/json",
    ) -> FeedResponse:
        """GET ``url`` and return the whole (decompressed) body.

        A 304 answer to a conditional request comes back with ``status == 304``
        and an empty body.

        Raises:
            FeedHostNotAllowed: ``url`` or a redirect target is not allowed.
            FeedTooLarge: The body exceeds ``max_bytes``.
            FeedHTTPError: A non-retryable HTTP error status.
            FeedError: Retries exhausted.
        """
        headers = {"Accept": accept}
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified

        async def once() -> FeedResponse:
            async with self._open(httpx.URL(url), headers) as response:
                if response.status_code == 304:
                    return FeedResponse(str(response.url), 304, b"", etag, last_modified)
                chunks = [chunk async for chunk in _capped(response, max_bytes)]
                return FeedResponse(
                    url=str(response.url),
                    status=response.status_code,
                    content=b"".join(chunks),
                    etag=response.headers.get("etag"),
                    last_modified=response.headers.get("last-modified"),
                )

        return await self._retrying(url, once)

    async def download(
        self, url: str, directory: Path, *, max_bytes: int, prefix: str = "feed-", suffix: str = ""
    ) -> FeedDownload:
        """Stream ``url`` into a new file in ``directory``, for bodies too large for memory.

        A failed attempt leaves no file behind.

        Raises:
            The same as :meth:`get`.
        """
        await asyncio.to_thread(directory.mkdir, parents=True, exist_ok=True)

        async def once() -> FeedDownload:
            fd, name = tempfile.mkstemp(dir=directory, prefix=prefix, suffix=suffix)
            path = Path(name)
            try:
                with os.fdopen(fd, "wb") as out:
                    async with self._open(httpx.URL(url), {"Accept": "*/*"}) as response:
                        if response.status_code == 304:
                            raise FeedError(f"GET {url} answered 304 to an unconditional request")
                        size = 0
                        async for chunk in _capped(response, max_bytes):
                            out.write(chunk)
                            size += len(chunk)
                        return FeedDownload(
                            url=str(response.url),
                            path=path,
                            size=size,
                            etag=response.headers.get("etag"),
                            last_modified=response.headers.get("last-modified"),
                        )
            except BaseException:
                await asyncio.to_thread(path.unlink, missing_ok=True)
                raise

        return await self._retrying(url, once)

    async def _retrying[T](self, url: str, once: Callable[[], Awaitable[T]]) -> T:
        for attempt in range(1, self._attempts + 1):
            try:
                return await once()
            except (httpx.TransportError, _Retryable) as exc:
                if attempt == self._attempts:
                    raise FeedError(f"GET {url} failed after {attempt} attempts: {exc!r}") from exc
                wait = getattr(exc, "retry_after", None)
                if wait is None:
                    wait = self._backoff * 2 ** (attempt - 1) * (0.5 + random.random())  # noqa: S311 - jitter, not crypto
                await self._sleep(min(wait, MAX_RETRY_WAIT_SECONDS))
        raise AssertionError("unreachable")

    @asynccontextmanager
    async def _open(self, url: httpx.URL, headers: dict[str, str]) -> AsyncIterator[httpx.Response]:
        """The response at the end of the redirect chain, every hop checked.

        Yields a 2xx response, or a 304 to a conditional request; raises for
        everything else.
        """
        for _ in range(MAX_REDIRECTS + 1):
            self._check(url)
            request_headers = {**headers, **self._auth_headers.get(url.host, {})}
            async with self._http.stream("GET", url, headers=request_headers) as response:
                # Before the redirect check: httpx counts every 3xx, 304 included, as is_redirect.
                if response.status_code != 304:
                    if response.has_redirect_location:
                        url = url.join(response.headers["location"])
                        continue
                    if response.is_redirect:
                        raise FeedError(f"GET {url} answered {response.status_code} without a usable Location")
                    if response.status_code in RETRY_STATUSES:
                        raise _Retryable(f"HTTP {response.status_code}", _retry_after(response))
                    if response.status_code >= 400:
                        raise FeedHTTPError(str(url), response.status_code)
                yield response
                return
        raise FeedError(f"GET {url}: more than {MAX_REDIRECTS} redirects")


async def _capped(response: httpx.Response, max_bytes: int) -> AsyncIterator[bytes]:
    """The (decompressed) body in chunks; fails as soon as it exceeds ``max_bytes``."""
    declared = response.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > max_bytes:
        raise FeedTooLarge(f"GET {response.url}: {declared} bytes announced, limit {max_bytes}")
    size = 0
    async for chunk in response.aiter_bytes():
        size += len(chunk)
        if size > max_bytes:
            raise FeedTooLarge(f"GET {response.url}: more than {max_bytes} bytes")
        yield chunk

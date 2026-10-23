from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from bgk_vuln_radar.api.middleware import (
    BodySizeLimitMiddleware,
    OriginCheckMiddleware,
    RequestContextMiddleware,
    SecurityHeadersMiddleware,
)


def make_app() -> FastAPI:
    app = FastAPI()

    @app.post("/echo")
    async def echo(body: dict[str, Any]) -> dict[str, Any]:
        return body

    @app.get("/ping")
    async def ping() -> dict[str, bool]:
        return {"ok": True}

    app.add_middleware(BodySizeLimitMiddleware, max_bytes=100)
    app.add_middleware(OriginCheckMiddleware, allowed_origins={"https://radar.test"})
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestContextMiddleware)
    return app


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=make_app()), base_url="https://radar.test") as c:
        yield c


async def test_security_headers_and_request_id(client: httpx.AsyncClient) -> None:
    response = await client.get("/ping")
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["content-security-policy"] == "default-src 'none'; frame-ancestors 'none'"
    assert len(response.headers["x-request-id"]) == 32


@pytest.mark.parametrize(
    ("headers", "status"),
    [
        ({}, 200),  # not a browser
        ({"Origin": "https://radar.test", "Sec-Fetch-Site": "same-origin"}, 200),
        ({"Origin": "https://evil.example"}, 403),
        ({"Origin": "null"}, 403),
        ({"Sec-Fetch-Site": "cross-site"}, 403),
        ({"Sec-Fetch-Site": "same-site"}, 403),  # a sibling host is another site for us
    ],
)
async def test_cross_origin_writes_are_refused(client: httpx.AsyncClient, headers: dict[str, str], status: int) -> None:
    response = await client.post("/echo", json={"a": 1}, headers=headers)
    assert response.status_code == status


async def test_cross_origin_reads_pass(client: httpx.AsyncClient) -> None:
    assert (await client.get("/ping", headers={"Origin": "https://evil.example"})).status_code == 200


async def test_body_limit_on_declared_length(client: httpx.AsyncClient) -> None:
    response = await client.post("/echo", json={"a": "x" * 200})
    assert response.status_code == 413


async def test_body_limit_on_chunked_body(client: httpx.AsyncClient) -> None:
    async def body() -> AsyncIterator[bytes]:
        yield b'{"a": "'
        for _ in range(20):
            yield b"x" * 10
        yield b'"}'

    response = await client.post("/echo", content=body(), headers={"Content-Type": "application/json"})
    assert response.status_code == 413


async def test_small_bodies_pass(client: httpx.AsyncClient) -> None:
    response = await client.post("/echo", json={"a": 1})
    assert response.status_code == 200 and response.json() == {"a": 1}

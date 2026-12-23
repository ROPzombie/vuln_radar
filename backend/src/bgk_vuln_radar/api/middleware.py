"""ASGI middleware: request IDs and access log, security headers, origin check, NUL check, body limit.

Written as plain ASGI (not ``BaseHTTPMiddleware``) so request and response
bodies are streamed through untouched.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Iterable

import structlog
from fastapi import HTTPException
from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

access_log = structlog.get_logger("bgk_vuln_radar.access")

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

#: For API responses. The TLS proxy adds the page-level headers (CSP for the UI, HSTS).
API_RESPONSE_HEADERS = (
    ("cache-control", "no-store"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("content-security-policy", "default-src 'none'; frame-ancestors 'none'"),
    ("cross-origin-resource-policy", "same-origin"),
)


class RequestContextMiddleware:
    """Gives every request an ID (logs, audit entries, ``X-Request-ID``) and logs it once.

    The access log records the path without the query string: during the OIDC
    callback the query holds the authorization code.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request_id = uuid.uuid4().hex
        scope.setdefault("state", {})["request_id"] = request_id
        structlog.contextvars.bind_contextvars(request_id=request_id)
        started = time.perf_counter()
        status = 500

        async def send_with_id(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                MutableHeaders(scope=message).append("x-request-id", request_id)
            await send(message)

        try:
            await self.app(scope, receive, send_with_id)
        finally:
            client = scope.get("client")
            access_log.info(
                "request",
                method=scope["method"],
                path=scope["path"],
                status=status,
                duration_ms=round((time.perf_counter() - started) * 1000, 1),
                client=client[0] if client else None,
            )
            structlog.contextvars.unbind_contextvars("request_id")


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp, headers: Iterable[tuple[str, str]] = API_RESPONSE_HEADERS) -> None:
        self.app = app
        self.headers = tuple(headers)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in self.headers:
                    if name not in headers:
                        headers[name] = value
            await send(message)

        await self.app(scope, receive, send_with_headers)


class OriginCheckMiddleware:
    """Refuses state-changing requests that a browser sent on behalf of another site.

    Browsers send ``Origin`` and ``Sec-Fetch-Site`` with every POST/PUT/PATCH/
    DELETE; neither can be set by page scripts. Requests without them (curl,
    scripts) pass, they cannot carry the SameSite=Strict session cookie of a
    victim anyway. This complements the CSRF token check in ``deps.get_auth``
    and is the only CSRF defence for the login endpoint, where no session exists yet.
    """

    def __init__(self, app: ASGIApp, allowed_origins: Iterable[str]) -> None:
        self.app = app
        self.allowed = frozenset(allowed_origins)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["method"] not in SAFE_METHODS:
            headers = Headers(scope=scope)
            origin = headers.get("origin")
            fetch_site = headers.get("sec-fetch-site")
            if (origin is not None and origin not in self.allowed) or (
                fetch_site is not None and fetch_site not in ("same-origin", "none")
            ):
                response = JSONResponse({"detail": "cross-origin request refused"}, status_code=403)
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


class NoNulMiddleware:
    """Refuses a request whose path or query string carries a NUL character (``%00``) with 400.

    PostgreSQL refuses text with NUL in it, so a search text carrying one would
    end in a 500 instead of a validation error (found by the API scan of
    2026-10-29). Request bodies are covered by ``schemas.common.RequestModel``.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            query: bytes = scope.get("query_string", b"")
            if "\x00" in scope.get("path", "") or b"%00" in query or b"\x00" in query:
                response = JSONResponse({"detail": "NUL characters are not allowed"}, status_code=400)
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


class BodySizeLimitMiddleware:
    """Refuses request bodies larger than ``max_bytes`` with 413.

    Checks the declared Content-Length first and counts the bytes as they
    arrive, so a chunked body cannot get around the limit either.
    """

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = Headers(scope=scope).get("content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > self.max_bytes):
            await JSONResponse({"detail": "request body too large"}, status_code=413)(scope, receive, send)
            return
        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    # fastapi's HTTPException: FastAPI re-raises it from body
                    # parsing instead of turning it into a 400.
                    raise HTTPException(status_code=413, detail="request body too large")
            return message

        await self.app(scope, limited_receive, send)

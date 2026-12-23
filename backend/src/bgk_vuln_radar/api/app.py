"""Assembles the FastAPI application."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
import procrastinate
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from bgk_vuln_radar import __version__
from bgk_vuln_radar.api.middleware import (
    BodySizeLimitMiddleware,
    NoNulMiddleware,
    OriginCheckMiddleware,
    RequestContextMiddleware,
    SecurityHeadersMiddleware,
)
from bgk_vuln_radar.api.routes import (
    account,
    added_software,
    advisories,
    audit,
    auth,
    findings,
    health,
    identity,
    inventory,
    mail,
    meta,
    news,
    rapid7,
    rapid7_gaps,
    session,
    sites,
    sources,
    teams,
    users,
    vulnerabilities,
)
from bgk_vuln_radar.auth.oidc import OidcClient
from bgk_vuln_radar.core.db import create_engine, create_sessionmaker
from bgk_vuln_radar.core.settings import Settings, get_settings
from bgk_vuln_radar.worker.app import build_app


async def _validation_error(request: Request, exc: Exception) -> JSONResponse:
    """422 without echoing the submitted values back (they may be passwords)."""
    raw = exc.errors() if isinstance(exc, RequestValidationError) else []
    errors = [{"loc": list(e.get("loc", ())), "msg": e.get("msg", ""), "type": e.get("type", "")} for e in raw]
    return JSONResponse({"detail": errors}, status_code=422)


def create_app(
    settings: Settings | None = None,
    *,
    jobs: procrastinate.App | None = None,
    oidc_http: httpx.AsyncClient | None = None,
) -> FastAPI:
    """Build the app. ``jobs`` and ``oidc_http`` can be injected by tests."""
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = create_engine(settings, application_name="bgk-vuln-radar-api")
        app.state.engine = engine
        app.state.sessionmaker = create_sessionmaker(engine)
        http = oidc_http or httpx.AsyncClient(
            timeout=httpx.Timeout(10.0),
            trust_env=True,
            follow_redirects=False,
            headers={"User-Agent": settings.http_user_agent},
        )
        app.state.oidc = OidcClient(settings, http) if settings.oidc_enabled else None
        app.state.jobs = jobs or build_app(settings)
        try:
            async with app.state.jobs.open_async():
                yield
        finally:
            if oidc_http is None:
                await http.aclose()
            await engine.dispose()

    app = FastAPI(
        title="bgk-vuln-radar",
        version=__version__,
        # No public docs: the schema is served to admins at /api/openapi.json.
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    for module in (
        health,
        auth,
        account,
        session,
        sites,
        teams,
        inventory,
        added_software,
        findings,
        identity,
        mail,
        users,
        sources,
        rapid7,
        rapid7_gaps,
        vulnerabilities,
        advisories,
        news,
        audit,
        meta,
    ):
        app.include_router(module.router)
    app.add_exception_handler(RequestValidationError, _validation_error)

    # Added last runs first: request context, then headers, origin check, NUL check, body limit.
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_body_bytes)
    app.add_middleware(NoNulMiddleware)
    app.add_middleware(OriginCheckMiddleware, allowed_origins=settings.allowed_origins)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestContextMiddleware)
    return app

"""API description and version, for signed-in users only."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from bgk_vuln_radar import __version__
from bgk_vuln_radar.api.deps import AdminAuth, Auth

router = APIRouter(prefix="/api", tags=["meta"])


@router.get("/version")
async def version(auth: Auth) -> dict[str, str]:
    return {"version": __version__}


@router.get("/openapi.json", include_in_schema=False)
async def openapi(request: Request, admin: AdminAuth) -> JSONResponse:
    """The OpenAPI schema. Not public: it maps out the whole attack surface."""
    return JSONResponse(request.app.openapi())

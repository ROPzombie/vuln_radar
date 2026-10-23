"""Reading the audit log (admins only). Nothing can change it through the API."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query
from sqlalchemy import select

from bgk_vuln_radar.api.deps import AdminAuth, DbSession
from bgk_vuln_radar.models import AuditLog
from bgk_vuln_radar.schemas.audit import AuditEntryOut

router = APIRouter(prefix="/api/audit", tags=["audit"])


@router.get("")
async def list_audit(
    admin: AdminAuth,
    db: DbSession,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    before_id: Annotated[int | None, Query(ge=1)] = None,
    action: Annotated[str | None, Query(max_length=64, pattern=r"^[a-z0-9_.]+$")] = None,
) -> list[AuditEntryOut]:
    """Newest first. ``action`` filters by prefix, e.g. ``auth.`` or ``site.member``.
    Page with ``before_id`` = the smallest ``id`` of the previous page."""
    query = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
    if before_id is not None:
        query = query.where(AuditLog.id < before_id)
    if action:
        query = query.where(AuditLog.action.startswith(action, autoescape=True))
    return [AuditEntryOut.model_validate(entry) for entry in (await db.scalars(query)).all()]

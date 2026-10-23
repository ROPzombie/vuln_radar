"""Audit entries: one row in ``audit_log`` plus one structured log line (for Splunk)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.models import AppUser, AuditLog

log = structlog.get_logger("bgk_vuln_radar.audit")


@dataclass(frozen=True, slots=True)
class AuditContext:
    """Where an action came from."""

    ip: str | None = None
    request_id: str | None = None


def record(
    db: AsyncSession,
    action: str,
    *,
    actor: AppUser | None,
    context: AuditContext | None = None,
    target_type: str | None = None,
    target_id: str | uuid.UUID | None = None,
    site_id: uuid.UUID | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Add an audit entry to the session. It is written when the caller commits."""
    context = context or AuditContext()
    entry = AuditLog(
        actor_id=actor.id if actor else None,
        actor_name=actor.display_name if actor else None,
        action=action,
        target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        site_id=site_id,
        ip=context.ip,
        request_id=context.request_id,
        details=details or {},
    )
    db.add(entry)
    log.info(
        "audit",
        action=action,
        actor=entry.actor_name,
        actor_id=str(entry.actor_id) if entry.actor_id else None,
        target_type=target_type,
        target_id=entry.target_id,
        site_id=str(site_id) if site_id else None,
        ip=context.ip,
        details=entry.details,
    )

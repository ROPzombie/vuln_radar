"""Audit log bodies."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from bgk_vuln_radar.schemas.common import ResponseModel


class AuditEntryOut(ResponseModel):
    id: int
    at: datetime
    actor_id: uuid.UUID | None
    actor_name: str | None
    action: str
    target_type: str | None
    target_id: str | None
    site_id: uuid.UUID | None
    ip: str | None
    details: dict[str, Any]

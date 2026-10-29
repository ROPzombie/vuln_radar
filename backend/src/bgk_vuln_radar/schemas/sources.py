"""Feed health and run history bodies."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from bgk_vuln_radar.schemas.common import ResponseModel


class SourceHealthOut(ResponseModel):
    name: str
    title: str
    #: What the feed's terms ask to show with its data (NVD's); empty for the others.
    notice: str
    status: Literal["ok", "stale", "failing", "never_run", "disabled"]
    enabled: bool
    interval_seconds: int
    last_success_at: datetime | None
    last_attempt_at: datetime | None
    last_changed_at: datetime | None
    records_last_run: int | None
    consecutive_failures: int
    #: Admins only; others get null.
    last_error: str | None
    anomaly: bool
    #: Start of the run in progress, if one is.
    running_since: datetime | None
    #: A retry of a failed run waits in the queue until then ("Run now" moves it to now).
    waiting_until: datetime | None = None


class IngestRunOut(ResponseModel):
    id: int
    source: str
    started_at: datetime
    finished_at: datetime | None
    status: str
    records_seen: int
    records_changed: int
    problems: int
    message: str | None


class RunRequested(ResponseModel):
    #: False if a run of this source was already queued for now.
    queued: bool

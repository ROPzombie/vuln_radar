"""Is each source delivering? Feeds tend to break silently, so this is checked
continuously and shown in the UI.

- ``ok``: last success within twice the expected interval.
- ``stale``: no success for longer than that.
- ``failing``: three or more failed runs in a row, or any failure of a source
  that never succeeded (its first run must not hide behind ``never_run``).
- ``never_run`` / ``disabled``: as named.

``running_since`` tells, independently of the status, that a run is in
progress: its lease is alive (``sources/runner.py``).

``anomaly`` flags a run that saw far fewer records than usual (less than a tenth
of the 7-day median), which often means a truncated or changed feed. Only for
feeds that deliver full snapshots (``Connector.steady_volume``).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.models import IngestRun, SourceState
from bgk_vuln_radar.sources.base import Connector

HealthStatus = Literal["ok", "stale", "failing", "never_run", "disabled"]
FAILING_AFTER = 3
MEDIAN_WINDOW = timedelta(days=7)


@dataclass(frozen=True, slots=True)
class SourceHealth:
    name: str
    title: str
    status: HealthStatus
    enabled: bool
    interval_seconds: int
    last_success_at: datetime | None
    last_attempt_at: datetime | None
    last_changed_at: datetime | None
    records_last_run: int | None
    consecutive_failures: int
    last_error: str | None
    anomaly: bool
    running_since: datetime | None = None


def evaluate(
    connector: type[Connector],
    state: SourceState | None,
    now: datetime,
    median_seen: float | None,
    running_since: datetime | None = None,
) -> SourceHealth:
    """Health of one source from its state row (``None`` if it never ran)."""
    enabled = state.enabled if state else True
    failures = state.consecutive_failures if state else 0
    last_success = state.last_success_at if state else None
    status: HealthStatus
    if not enabled:
        status = "disabled"
    elif failures >= FAILING_AFTER or (failures and last_success is None):
        status = "failing"
    elif last_success is None:
        status = "never_run"
    elif now - last_success > 2 * connector.interval:
        status = "stale"
    else:
        status = "ok"
    seen = state.records_last_run if state else None
    anomaly = (
        connector.steady_volume
        and median_seen is not None
        and median_seen >= 10
        and seen is not None
        and seen < median_seen / 10
    )
    return SourceHealth(
        name=connector.name,
        title=connector.title,
        status=status,
        enabled=enabled,
        interval_seconds=int(connector.interval.total_seconds()),
        last_success_at=last_success,
        last_attempt_at=state.last_attempt_at if state else None,
        last_changed_at=state.last_changed_at if state else None,
        records_last_run=seen,
        consecutive_failures=failures,
        last_error=state.last_error if state else None,
        anomaly=anomaly,
        # A run marked as running whose lease has lapsed is dead, not running.
        running_since=running_since if state and state.lease_until and state.lease_until > now else None,
    )


async def median_records_seen(db: AsyncSession, now: datetime) -> dict[str, float]:
    """Median records per successful download run over the last 7 days, per source."""
    rows = await db.execute(
        select(IngestRun.source, func.percentile_cont(0.5).within_group(IngestRun.records_seen))
        .where(IngestRun.status == "success", IngestRun.started_at >= now - MEDIAN_WINDOW)
        .group_by(IngestRun.source)
    )
    return {source: float(median) for source, median in rows if median is not None}


async def all_health(db: AsyncSession, connectors: list[type[Connector]], now: datetime) -> list[SourceHealth]:
    states = {s.name: s for s in (await db.scalars(select(SourceState))).all()}
    medians = await median_records_seen(db, now)
    running = {
        source: started
        for source, started in await db.execute(
            select(IngestRun.source, func.max(IngestRun.started_at))
            .where(IngestRun.status == "running")
            .group_by(IngestRun.source)
        )
    }
    return [evaluate(c, states.get(c.name), now, medians.get(c.name), running.get(c.name)) for c in connectors]

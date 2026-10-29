"""Health and run history of the vulnerability feeds."""

from __future__ import annotations

from dataclasses import asdict
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import select, text

from bgk_vuln_radar.api.deps import AdminAuth, Auth, DbSession, audit_context
from bgk_vuln_radar.core import audit
from bgk_vuln_radar.models import IngestRun
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.schemas.sources import IngestRunOut, RunRequested, SourceHealthOut
from bgk_vuln_radar.sources.health import all_health
from bgk_vuln_radar.sources.registry import CONNECTORS
from bgk_vuln_radar.worker.app import defer_ingest, ingest_lock

router = APIRouter(prefix="/api/sources", tags=["sources"])


def _known(name: str) -> str:
    if name not in CONNECTORS:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such source")
    return name


@router.get("")
async def list_sources(auth: Auth, db: DbSession) -> list[SourceHealthOut]:
    """Every source with its health. Error details only for admins."""
    healths = await all_health(db, list(CONNECTORS.values()), utcnow())
    # Runs that wait for later: retries (a run queued for now has no scheduled time).
    rows = await db.execute(
        text(
            "SELECT queueing_lock, min(scheduled_at) FROM procrastinate_jobs "
            "WHERE status = 'todo' AND scheduled_at > now() GROUP BY queueing_lock"
        )
    )
    waiting = {lock: until for lock, until in rows}
    return [
        SourceHealthOut.model_validate(
            {
                **asdict(h),
                "notice": CONNECTORS[h.name].notice,
                "last_error": h.last_error if auth.user.is_admin else None,
                "waiting_until": waiting.get(ingest_lock(h.name)),
            }
        )
        for h in healths
    ]


@router.get("/{name}/runs")
async def list_runs(
    name: str, admin: AdminAuth, db: DbSession, limit: Annotated[int, Query(ge=1, le=200)] = 50
) -> list[IngestRunOut]:
    runs = await db.scalars(
        select(IngestRun).where(IngestRun.source == _known(name)).order_by(IngestRun.id.desc()).limit(limit)
    )
    return [IngestRunOut.model_validate(run) for run in runs.all()]


@router.post("/{name}/run", status_code=status.HTTP_202_ACCEPTED)
async def request_run(name: str, request: Request, admin: AdminAuth, db: DbSession) -> RunRequested:
    """Queue a run now instead of waiting for the schedule; a waiting retry is moved to now."""
    queued = await defer_ingest(request.app.state.jobs, _known(name))
    audit.record(
        db,
        "source.run",
        actor=admin.user,
        context=audit_context(request),
        target_type="source",
        target_id=name,
        details={"queued": queued},
    )
    await db.commit()
    return RunRequested(queued=queued)

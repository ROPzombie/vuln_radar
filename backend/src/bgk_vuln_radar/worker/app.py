"""Task definitions, schedules and the worker entry point.

Queues, and the container that works each of them:

- ``ingest``, ``notify``: ``worker-egress``, the only container with internet
  access. It handles feed data and the Rapid7 download only.
- ``maintenance``, ``import`` (later also ``match``, ``score``): ``worker``,
  which has no internet access. Uploaded files and Rapid7 exports are parsed
  there, so a parser bug cannot be used to send data out.

Periodic jobs are deferred by whichever worker runs; Procrastinate makes sure
each schedule fires once. Each source has a queueing lock (no pile-up of
waiting runs) and a lock (never two runs at the same time).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import httpx
import procrastinate
import structlog
from procrastinate.exceptions import AlreadyEnqueued
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from bgk_vuln_radar.auth.sessions import delete_expired
from bgk_vuln_radar.core.db import create_engine, create_sessionmaker
from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.inventory import runs as rapid7_runs
from bgk_vuln_radar.models import IngestRun
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.sources.health import all_health
from bgk_vuln_radar.sources.http import create_feed_http_client
from bgk_vuln_radar.sources.registry import CONNECTORS
from bgk_vuln_radar.sources.runner import run_connector

log = structlog.get_logger(__name__)

TASK_INGEST = "radar.ingest_source"
TASK_RAPID7_FETCH = "radar.rapid7_fetch"
TASK_RAPID7_IMPORT = "radar.rapid7_import"
#: Download and import of the Rapid7 export never overlap (they share the staging volume).
RAPID7_LOCK = "rapid7"
EGRESS_QUEUES = ("ingest", "notify")
INTERNAL_QUEUES = ("maintenance", "import")
#: Run history (and the problems it recorded) is kept this long.
RUN_RETENTION = timedelta(days=90)


@dataclass(frozen=True, slots=True)
class WorkerResources:
    """Connections a worker process shares between its jobs."""

    settings: Settings
    engine: AsyncEngine
    sessionmaker: async_sessionmaker[AsyncSession]
    feed_http: httpx.AsyncClient

    @classmethod
    def create(cls, settings: Settings) -> WorkerResources:
        engine = create_engine(settings, application_name="bgk-vuln-radar-worker")
        return cls(settings, engine, create_sessionmaker(engine), create_feed_http_client(settings.http_user_agent))

    async def aclose(self) -> None:
        await self.feed_http.aclose()
        await self.engine.dispose()


def _ingest_lock(source: str) -> str:
    return f"ingest:{source}"


def build_app(settings: Settings, resources: WorkerResources | None = None) -> procrastinate.App:
    """The job queue app. Without ``resources`` it can only defer jobs (api process)."""
    app = procrastinate.App(
        connector=procrastinate.PsycopgConnector(
            conninfo=settings.libpq_conninfo,
            min_size=1,
            max_size=4,
            kwargs={"application_name": "bgk-vuln-radar-jobs"},
        )
    )

    def need() -> WorkerResources:
        if resources is None:
            raise RuntimeError("jobs run in worker processes only")
        return resources

    # ``timestamp`` comes first: periodic jobs pass it, manually queued ones do not.
    @app.task(name=TASK_INGEST, queue="ingest", retry=procrastinate.RetryStrategy(max_attempts=3, exponential_wait=60))
    async def ingest_source(timestamp: int | None = None, *, source: str) -> dict[str, Any]:
        res = need()
        connector = CONNECTORS[source]()
        summary = await run_connector(connector, res.sessionmaker, res.feed_http, res.settings)
        return summary.as_dict()

    for connector in CONNECTORS.values():
        app.periodic(
            cron=connector.schedule,
            periodic_id=_ingest_lock(connector.name),
            task_kwargs={"source": connector.name},
            queueing_lock=_ingest_lock(connector.name),
            lock=_ingest_lock(connector.name),
        )(ingest_source)

    # 03:00 and 04:00 UTC: one of them is 05:00 in Berlin, in summer and in winter.
    @app.periodic(cron="0 3,4 * * *", periodic_id="rapid7")
    @app.task(name=TASK_RAPID7_FETCH, queue="ingest", lock=RAPID7_LOCK, queueing_lock="rapid7-fetch")
    async def rapid7_fetch(timestamp: int | None = None, *, trigger: str = "schedule") -> None:
        """Download the Rapid7 export (worker-egress), then queue its import on the worker."""
        if timestamp is not None and not rapid7_runs.is_import_hour(timestamp):
            return
        res = need()
        run_id = await rapid7_runs.fetch(res.settings, res.sessionmaker, trigger)
        if run_id is not None:
            await app.configure_task(TASK_RAPID7_IMPORT, queue="import", lock=RAPID7_LOCK).defer_async(run_id=run_id)

    @app.task(name=TASK_RAPID7_IMPORT, queue="import", lock=RAPID7_LOCK)
    async def rapid7_import(*, run_id: int) -> None:
        """Aggregate a downloaded Rapid7 export into each site's software (no internet access)."""
        res = need()
        await rapid7_runs.import_files(res.settings, res.sessionmaker, run_id)

    @app.periodic(cron="*/15 * * * *", periodic_id="cleanup")
    @app.task(name="radar.cleanup", queue="maintenance", queueing_lock="cleanup")
    async def cleanup(timestamp: int) -> None:
        res = need()
        async with res.sessionmaker() as db:
            await delete_expired(db, res.settings)
            await db.commit()

    @app.periodic(cron="*/15 * * * *", periodic_id="source-health")
    @app.task(name="radar.check_source_health", queue="maintenance", queueing_lock="source-health")
    async def check_source_health(timestamp: int) -> None:
        """Log unhealthy sources as warnings (alerting picks them up from the log)."""
        res = need()
        async with res.sessionmaker() as db:
            healths = await all_health(db, list(CONNECTORS.values()), utcnow())
        for health in healths:
            if health.status in ("stale", "failing") or health.anomaly:
                log.warning(
                    "source.unhealthy",
                    source=health.name,
                    status=health.status,
                    anomaly=health.anomaly,
                    last_success_at=health.last_success_at.isoformat() if health.last_success_at else None,
                    last_error=health.last_error,
                )

    @app.periodic(cron="30 3 * * *", periodic_id="prune-runs")
    @app.task(name="radar.prune_runs", queue="maintenance", queueing_lock="prune-runs")
    async def prune_runs(timestamp: int) -> None:
        res = need()
        async with res.sessionmaker() as db:
            await db.execute(delete(IngestRun).where(IngestRun.started_at < utcnow() - RUN_RETENTION))
            await db.commit()

    return app


async def defer_ingest(app: procrastinate.App, source: str) -> bool:
    """Queue a run of ``source`` now.

    Returns:
        False if one is already waiting in the queue.
    """
    lock = _ingest_lock(source)
    try:
        await app.configure_task(TASK_INGEST, queue="ingest", lock=lock, queueing_lock=lock).defer_async(source=source)
    except AlreadyEnqueued:
        return False
    return True


async def defer_rapid7(app: procrastinate.App, trigger: str) -> bool:
    """Queue a Rapid7 import now.

    Returns:
        False if one is already waiting in the queue.
    """
    try:
        await app.configure_task(
            TASK_RAPID7_FETCH, queue="ingest", lock=RAPID7_LOCK, queueing_lock="rapid7-fetch"
        ).defer_async(trigger=trigger)
    except AlreadyEnqueued:
        return False
    return True


async def run_worker(settings: Settings, queues: Sequence[str], *, concurrency: int = 2) -> None:
    """Work ``queues`` until SIGINT/SIGTERM."""
    resources = WorkerResources.create(settings)
    app = build_app(settings, resources)
    try:
        async with app.open_async():
            await app.run_worker_async(queues=list(queues), concurrency=concurrency, install_signal_handlers=True)
    finally:
        await resources.aclose()

"""Runs whose worker died: the source is freed, the run marked and counted; their jobs go back to the queue,
a few times."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable
from datetime import timedelta
from typing import ClassVar

import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import IngestRun, Rapid7Run, SourceState
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.sources.base import Connector, FeedRecord, FetchContext, RecordProblem
from bgk_vuln_radar.sources.http import FeedHTTPError
from bgk_vuln_radar.sources.kev import CisaKev
from bgk_vuln_radar.sources.runner import INTERRUPTED, RunSummary, run_connector
from bgk_vuln_radar.worker import app as worker
from bgk_vuln_radar.worker.app import MATCH_REQUEUES, MAX_REQUEUES, TASK_MATCH, WorkerResources, build_app

from conftest import FIXTURES, Recorded, login

pytestmark = pytest.mark.db

KEV = (FIXTURES / "kev_sample.json").read_bytes()


async def kev_run(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings) -> RunSummary:
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=KEV))) as http:
        return await run_connector(CisaKev(), sessionmaker, http, settings)


async def dead_run(
    sessionmaker: async_sessionmaker[AsyncSession], source: str, lease_left: timedelta, job_id: int | None = None
) -> int:
    """A run marked as running, as a worker that died in its middle leaves it."""
    async with sessionmaker() as db:
        db.add(SourceState(name=source, lease_until=utcnow() + lease_left))
        run = IngestRun(source=source, status="running", job_id=job_id)
        db.add(run)
        await db.commit()
        return run.id


async def test_a_dead_run_frees_its_source_when_the_lease_lapses(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    run_id = await dead_run(sessionmaker, "cisa_kev", timedelta(minutes=-1))
    summary = await kev_run(sessionmaker, settings)
    assert summary.status == "success"
    async with sessionmaker() as db:
        run = await db.get(IngestRun, run_id)
        assert run is not None and (run.status, run.message) == ("failed", INTERRUPTED)
        assert run.finished_at is not None
        new = await db.get(IngestRun, summary.run_id)
        assert new is not None and new.job_id is None  # started like on the command line
        state = await db.get(SourceState, "cisa_kev")
        assert state is not None and (state.consecutive_failures, state.last_error) == (0, None)


async def test_an_interrupted_run_counts_as_a_failure(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    await dead_run(sessionmaker, "cisa_kev", timedelta(minutes=-1))
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(404))) as http:
        with pytest.raises(FeedHTTPError):
            await run_connector(CisaKev(), sessionmaker, http, settings)
    async with sessionmaker() as db:
        state = await db.get(SourceState, "cisa_kev")
        assert state is not None and state.consecutive_failures == 2  # the interrupted run and this one


async def test_a_live_run_keeps_its_source(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings) -> None:
    await dead_run(sessionmaker, "cisa_kev", timedelta(minutes=10))
    assert (await kev_run(sessionmaker, settings)).status == "skipped"


class Watching(Connector):
    """Yields three records and notes the source's lease before each one."""

    name: ClassVar[str] = "test_watching"
    title: ClassVar[str] = "watching"
    schedule: ClassVar[str] = "0 * * * *"
    interval: ClassVar[timedelta] = timedelta(hours=1)
    allowed_hosts: ClassVar[frozenset[str]] = frozenset()

    def __init__(self, sessionmaker: async_sessionmaker[AsyncSession]) -> None:
        self.sessionmaker = sessionmaker
        self.leases: list[object] = []

    async def fetch(self, ctx: FetchContext) -> AsyncIterator[FeedRecord | RecordProblem]:
        for number in range(3):
            async with self.sessionmaker() as db:
                self.leases.append(
                    await db.scalar(select(SourceState.lease_until).where(SourceState.name == self.name))
                )
            yield FeedRecord(source_id=f"r{number}", payload={"number": number})


async def test_every_stored_batch_renews_the_lease(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    connector = Watching(sessionmaker)
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(404))) as http:
        summary = await run_connector(connector, sessionmaker, http, settings, batch_size=1)
    assert summary.status == "success"
    first, second, third = connector.leases
    assert first is not None and first < second < third  # type: ignore[operator]
    async with sessionmaker() as db:
        assert await db.scalar(select(SourceState.lease_until).where(SourceState.name == connector.name)) is None


async def add_job(
    db: AsyncSession,
    queue: str,
    task: str,
    lock: str,
    args: dict[str, str],
    status: str,
    worker: int | None,
    *,
    attempts: int = 0,
) -> int:
    job_id: int = (
        await db.execute(
            text(
                "INSERT INTO procrastinate_jobs "
                "(queue_name, task_name, lock, queueing_lock, args, status, worker_id, attempts) "
                "VALUES (:queue, :task, :lock, :lock, CAST(:args AS jsonb), "
                "CAST(:status AS procrastinate_job_status), :worker, :attempts) RETURNING id"
            ),
            {
                "queue": queue,
                "task": task,
                "lock": lock,
                "args": json.dumps(args),
                "status": status,
                "worker": worker,
                "attempts": attempts,
            },
        )
    ).scalar_one()
    return job_id


async def dead_worker(db: AsyncSession) -> int:
    """A worker silent for ten minutes."""
    silent = text(
        "INSERT INTO procrastinate_workers (last_heartbeat) VALUES (now() - interval '10 minutes') RETURNING id"
    )
    worker: int = (await db.execute(silent)).scalar_one()
    return worker


async def recover(engine: AsyncEngine, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings) -> None:
    http = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(404)))
    app = build_app(settings, WorkerResources(settings, engine, sessionmaker, http))
    async with app.open_async():
        await app.tasks["radar.recover_stalled_jobs"](timestamp=0)
    await http.aclose()


async def test_jobs_of_a_dead_worker_go_back_to_the_queue(
    engine: AsyncEngine, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    async with sessionmaker() as db:
        # Stopped in the middle of two jobs.
        worker = await dead_worker(db)
        ingest = await add_job(
            db, "ingest", "radar.ingest_source", "ingest:cvelist", {"source": "cvelist"}, "doing", worker
        )
        await add_job(db, "match", "radar.normalize", "normalize:epss", {"source": "epss"}, "doing", worker)
        # The same normalisation already waits behind it.
        await add_job(db, "match", "radar.normalize", "normalize:epss", {"source": "epss"}, "todo", None)
        await db.commit()
    run_id = await dead_run(sessionmaker, "cvelist", timedelta(minutes=25), job_id=ingest)
    await recover(engine, sessionmaker, settings)

    async with sessionmaker() as db:
        jobs = (await db.execute(text("SELECT task_name, status FROM procrastinate_jobs ORDER BY id"))).all()
        state = await db.get(SourceState, "cvelist")
        run = await db.get(IngestRun, run_id)
    assert [tuple(j) for j in jobs] == [
        ("radar.ingest_source", "todo"),  # requeued, and free to run: the source is released
        ("radar.normalize", "failed"),  # its successor does the work
        ("radar.normalize", "todo"),
    ]
    assert state is not None and state.lease_until is None
    assert (state.consecutive_failures, state.last_error) == (1, INTERRUPTED)
    assert run is not None and (run.status, run.message) == ("failed", INTERRUPTED)


async def die_again(db: AsyncSession, job_id: int) -> None:
    """The job was taken by another worker, which died in its middle too."""
    await db.execute(
        text("UPDATE procrastinate_jobs SET status = 'doing', worker_id = :worker WHERE id = :id"),
        {"worker": await dead_worker(db), "id": job_id},
    )
    await db.commit()


async def test_a_matching_that_kills_its_worker_each_time_is_given_up(
    engine: AsyncEngine,
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """2026-12-09: the matching of one site needed more memory than the worker had, and was queued again
    308 times in nine days. A site's matching goes behind the ones that wait, and is given up the third time."""
    log = Recorded()
    monkeypatch.setattr(worker, "log", log)
    site = {"site": "5b0c8b0e-6f0f-4f0e-9c59-0d1c1b9f7a10"}
    async with sessionmaker() as db:
        job = await add_job(db, "match", TASK_MATCH, "match", site, "doing", await dead_worker(db))
        await db.commit()
    seen = []
    for _ in range(MATCH_REQUEUES + 1):
        await recover(engine, sessionmaker, settings)
        async with sessionmaker() as db:
            row = await db.execute(
                text("SELECT status, priority, attempts FROM procrastinate_jobs WHERE id = :id"), {"id": job}
            )
            seen.append(tuple(row.one()))
            if seen[-1][0] == "todo":
                await die_again(db, job)
    assert seen == [("todo", -1, 1), ("todo", -2, 2), ("failed", -2, 3)]  # attempts: the times it ran
    assert [(level, event) for level, event, _ in log.events] == [
        ("warning", "job.stalled"),
        ("warning", "job.stalled"),
        ("error", "job.abandoned"),
    ]
    assert log.events[-1][2] == {
        "job_id": job,
        "task": TASK_MATCH,
        "args": site,
        "died": 3,
        "hint": "its worker died every time it ran: out of memory? (DEPLOYMENT.md, Troubleshooting)",
    }
    await recover(engine, sessionmaker, settings)  # a job given up is left alone
    assert len(log.events) == 3


async def test_the_jobs_that_died_beside_it_get_more_tries(
    engine: AsyncEngine,
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A normalisation or an import that ran in the worker a matching killed is not the reason: it keeps its
    place in the queue, and is given up much later."""
    log = Recorded()
    monkeypatch.setattr(worker, "log", log)
    async with sessionmaker() as db:
        job = await add_job(
            db,
            "match",
            "radar.normalize",
            "normalize:epss",
            {"source": "epss"},
            "doing",
            await dead_worker(db),
            attempts=MAX_REQUEUES - 1,
        )
        await db.commit()
    await recover(engine, sessionmaker, settings)
    async with sessionmaker() as db:
        row = await db.execute(
            text("SELECT status, priority, attempts FROM procrastinate_jobs WHERE id = :id"), {"id": job}
        )
        assert tuple(row.one()) == ("todo", 0, MAX_REQUEUES)
        await die_again(db, job)
    await recover(engine, sessionmaker, settings)
    async with sessionmaker() as db:
        assert await db.scalar(text("SELECT status FROM procrastinate_jobs WHERE id = :id"), {"id": job}) == "failed"
    assert [(event, fields.get("died")) for _, event, fields in log.events] == [
        ("job.stalled", None),
        ("job.abandoned", MAX_REQUEUES + 1),
    ]


async def test_a_run_started_since_keeps_the_source(
    engine: AsyncEngine, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    """The dead job's lease ran out, and a run from the command line took the source over."""
    async with sessionmaker() as db:
        ingest = await add_job(
            db, "ingest", "radar.ingest_source", "ingest:cvelist", {"source": "cvelist"}, "doing", await dead_worker(db)
        )
        db.add(IngestRun(source="cvelist", status="failed", message=INTERRUPTED, job_id=ingest))
        await db.commit()
    run_id = await dead_run(sessionmaker, "cvelist", timedelta(minutes=25))
    await recover(engine, sessionmaker, settings)

    async with sessionmaker() as db:
        state = await db.get(SourceState, "cvelist")
        run = await db.get(IngestRun, run_id)
    assert state is not None and state.lease_until is not None and state.consecutive_failures == 0
    assert run is not None and run.status == "running"


async def test_a_dead_rapid7_download_is_marked_interrupted(
    engine: AsyncEngine, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    async with sessionmaker() as db:
        await add_job(db, "ingest", "radar.rapid7_fetch", "rapid7", {"trigger": "test"}, "doing", await dead_worker(db))
        # Downloaded earlier, its import queued behind the dead download.
        waiting = Rapid7Run(trigger="test", software_export_id="s", asset_export_id="a")
        dead = Rapid7Run(trigger="test")
        db.add_all([waiting, dead])
        await db.commit()
    await recover(engine, sessionmaker, settings)

    async with sessionmaker() as db:
        still = await db.get(Rapid7Run, waiting.id, populate_existing=True)
        assert still is not None and still.status == "running"
        stopped = await db.get(Rapid7Run, dead.id, populate_existing=True)
        assert stopped is not None and (stopped.status, stopped.message) == ("failed", "interrupted")
        assert stopped.finished_at is not None


async def test_the_sources_api_tells_a_running_run(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await dead_run(sessionmaker, "cvelist", timedelta(minutes=20))  # alive: its lease runs
    await dead_run(sessionmaker, "epss", timedelta(minutes=-5))  # dead: its lease lapsed
    await login(client, await make_admin())  # type: ignore[misc]
    sources = {s["name"]: s for s in (await client.get("/api/sources")).json()}
    assert sources["cvelist"]["running_since"] is not None
    assert sources["epss"]["running_since"] is None
    assert sources["cisa_kev"]["running_since"] is None

"""The matching's jobs: one per site; a site that fails goes behind the sites that wait."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator

import httpx
import procrastinate
import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.matching.engine import MatchSummary
from bgk_vuln_radar.models import SiteMatch
from bgk_vuln_radar.worker import app as worker
from bgk_vuln_radar.worker.app import TASK_MATCH, WorkerResources, build_app, defer_match

from conftest import create_site

pytestmark = pytest.mark.db


@pytest.fixture
async def app(
    engine: AsyncEngine, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> AsyncIterator[procrastinate.App]:
    async with httpx.AsyncClient() as http:
        app = build_app(settings, WorkerResources(settings, engine, sessionmaker, http))
        async with app.open_async():
            yield app


async def jobs(sessionmaker: async_sessionmaker[AsyncSession]) -> list[tuple[object, ...]]:
    """The matching jobs in the order they were queued: site, status, priority, times run, waits for later."""
    async with sessionmaker() as db:
        rows = await db.execute(
            text(
                "SELECT args->>'site', status::text, priority, attempts, coalesce(scheduled_at > now(), false) "
                "FROM procrastinate_jobs WHERE task_name = :task ORDER BY id"
            ),
            {"task": TASK_MATCH},
        )
        return [tuple(row) for row in rows]


async def work(app: procrastinate.App) -> None:
    """A worker on the match queue, until no job is due."""
    await app.run_worker_async(queues=["match"], wait=False, install_signal_handlers=False, listen_notify=False)


async def test_the_matching_of_all_sites_is_a_job_per_site(
    app: procrastinate.App, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    first, second = [str(await create_site(sessionmaker, slug)) for slug in ("ams", "fra")]
    assert await defer_match(app)
    assert not await defer_match(app)  # one waits already
    assert await app.tasks[TASK_MATCH]() == []
    async with sessionmaker() as db:
        queued = await db.execute(text("SELECT args->>'site', lock, queueing_lock FROM procrastinate_jobs ORDER BY id"))
        assert [tuple(row) for row in queued] == [
            (None, None, "match:all"),  # no lock: it need not wait for the matching that runs
            (first, "match", f"match:{first}"),
            (second, "match", f"match:{second}"),
        ]
    await app.tasks[TASK_MATCH]()  # the data changed again: each site waits already
    assert not await defer_match(app, uuid.UUID(first))
    assert len(await jobs(sessionmaker)) == 3


async def test_a_site_whose_matching_fails_lets_the_others_pass(
    app: procrastinate.App, sessionmaker: async_sessionmaker[AsyncSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Until 2026-12-09 one job matched the sites in turn: the first that failed kept the ones after it
    from their matching. Now each has its job, and the failed one is tried again behind the others."""
    bad, good, fine = [await create_site(sessionmaker, slug) for slug in ("ams", "fra", "zrh")]
    match_site = worker.match_site

    async def failing(sessionmaker: async_sessionmaker[AsyncSession], site_id: uuid.UUID) -> MatchSummary:
        if site_id == bad:
            raise MemoryError("too large")
        return await match_site(sessionmaker, site_id)

    monkeypatch.setattr(worker, "match_site", failing)
    await defer_match(app)
    await work(app)
    assert await jobs(sessionmaker) == [
        (None, "succeeded", 0, 1, False),
        (str(bad), "todo", -1, 1, True),  # tried again in a minute, behind what waits then
        (str(good), "succeeded", 0, 1, False),
        (str(fine), "succeeded", 0, 1, False),
    ]
    async with sessionmaker() as db:
        assert set(await db.scalars(select(SiteMatch.site_id))) == {good, fine}

    # The data changes while it waits: its retry is moved to now, and runs after the others' matchings.
    await defer_match(app)
    await work(app)
    assert await jobs(sessionmaker) == [
        (None, "succeeded", 0, 1, False),
        (str(bad), "todo", -2, 2, True),
        (str(good), "succeeded", 0, 1, False),
        (str(fine), "succeeded", 0, 1, False),
        (None, "succeeded", 0, 1, False),
        (str(good), "succeeded", 0, 1, False),
        (str(fine), "succeeded", 0, 1, False),
    ]

    # Why the lower priority: Procrastinate does not let a job pass an earlier one of the same lock and
    # priority, even one that waits for its retry. (Should this fail, it does now, and ``RetryBehind`` can go.)
    async with sessionmaker() as db:
        await db.execute(text("UPDATE procrastinate_jobs SET priority = 0 WHERE status = 'todo'"))
        await db.commit()
    await defer_match(app, good)
    await work(app)
    assert (await jobs(sessionmaker))[-1] == (str(good), "todo", 0, 0, False)

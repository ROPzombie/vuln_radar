"""Sites whose matching is overdue (``matching/health.py``): the worker's warning, and the ``health`` command."""

from __future__ import annotations

from datetime import datetime, timedelta

import httpx
import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from bgk_vuln_radar import cli
from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.matching.health import OVERDUE_AFTER, Overdue, overdue
from bgk_vuln_radar.models import SiteMatch, Software, SourceState
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.sources.registry import CONNECTORS
from bgk_vuln_radar.worker import app as worker
from bgk_vuln_radar.worker.app import WorkerResources, build_app
from matching_scenario import add_software

from conftest import Recorded, create_site

pytestmark = pytest.mark.db

NOW = utcnow()
LONG = OVERDUE_AFTER + timedelta(hours=1)
HOUR = timedelta(hours=1)


async def site(
    sessionmaker: async_sessionmaker[AsyncSession],
    slug: str,
    *,
    software_since: timedelta | None,
    matched: timedelta | None,
) -> None:
    """A site whose software came in ``software_since`` ago (None: it has none), last matched ``matched`` ago."""
    site_id = await create_site(sessionmaker, slug)
    if software_since is not None:
        await add_software(sessionmaker, site_id, [("Acme", "Widget", "1.0", "Ubuntu Linux 24.04")])
    async with sessionmaker() as db:
        if software_since is not None:
            await db.execute(
                update(Software).where(Software.site_id == site_id).values(first_seen=NOW - software_since)
            )
        if matched is not None:
            db.add(SiteMatch(site_id=site_id, matched_at=NOW - matched, software=1))
        await db.commit()


async def data_changed(sessionmaker: async_sessionmaker[AsyncSession], ago: timedelta, feed: str = "cvelist") -> None:
    async with sessionmaker() as db:
        db.add(SourceState(name=feed, last_changed_at=NOW - ago))
        await db.commit()


async def late(sessionmaker: async_sessionmaker[AsyncSession]) -> list[Overdue]:
    async with sessionmaker() as db:
        return await overdue(db, NOW)


async def test_a_site_is_overdue_when_data_waits_for_hours(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    await site(sessionmaker, "starved", software_since=LONG * 20, matched=LONG)
    await site(sessionmaker, "matched", software_since=LONG * 20, matched=HOUR)
    await site(sessionmaker, "empty", software_since=None, matched=LONG)  # nothing to match
    assert await late(sessionmaker) == []  # no vulnerability data has come in since
    await data_changed(sessionmaker, LONG * 2, "epss")
    assert await late(sessionmaker) == []  # that was matched
    await data_changed(sessionmaker, HOUR * 2)
    assert await late(sessionmaker) == [Overdue("starved", NOW - LONG)]


async def test_a_site_never_matched_is_overdue_once_its_software_is_old(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await site(sessionmaker, "forgotten", software_since=LONG, matched=None)
    await site(sessionmaker, "imported", software_since=HOUR, matched=None)  # its first matching is due
    await site(sessionmaker, "planned", software_since=None, matched=None)
    assert await late(sessionmaker) == [Overdue("forgotten", None)]


async def test_the_worker_warns_about_overdue_sites(
    engine: AsyncEngine,
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    log = Recorded()
    monkeypatch.setattr(worker, "log", log)
    async with httpx.AsyncClient() as http:
        app = build_app(settings, WorkerResources(settings, engine, sessionmaker, http))
        await app.tasks["radar.check_matching"](timestamp=0)
        assert log.events == []  # all is well: nothing is said
        await site(sessionmaker, "fra-all", software_since=LONG * 20, matched=LONG)
        await site(sessionmaker, "new", software_since=LONG, matched=None)
        await data_changed(sessionmaker, HOUR)
        await app.tasks["radar.check_matching"](timestamp=0)
    ((level, event, fields),) = log.events
    assert (level, event, fields["sites"]) == ("warning", "match.overdue", ["fra-all", "new"])
    assert datetime.fromisoformat(fields["oldest"]) == NOW - LONG


async def test_the_health_command_names_what_is_wrong(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    feeds = len(CONNECTORS)
    assert await cli.health_checks(settings) == [
        (0, "feeds", f"{feeds} feeds, none unhealthy"),  # none has run yet: nothing is wrong
        (0, "matching", "no site is overdue"),
    ]
    await site(sessionmaker, "fra-all", software_since=LONG * 20, matched=LONG)
    await site(sessionmaker, "new", software_since=LONG, matched=None)
    async with sessionmaker() as db:
        db.add(SourceState(name="cvelist", last_changed_at=utcnow(), last_success_at=utcnow()))
        db.add(SourceState(name="epss", consecutive_failures=3, last_error="answered 503"))
        await db.commit()
    assert await cli.health_checks(settings) == [
        (1, "feeds", f"1 of {feeds} unhealthy: epss (failing)"),
        (2, "matching", f"overdue: fra-all (last {NOW - LONG:%Y-%m-%d %H:%M} UTC), new (never)"),
    ]


def test_the_health_commands_exit_code_is_the_worst_state(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    async def checks(_: Settings) -> list[tuple[int, str, str]]:
        return [(1, "feeds", "1 of 15 unhealthy: epss (failing)"), (0, "matching", "no site is overdue")]

    monkeypatch.setattr(cli, "health_checks", checks)
    monkeypatch.setattr(cli, "configure_logging", lambda *a, **k: None)
    monkeypatch.setattr(cli, "load_settings", lambda: settings)
    assert cli.main(["health"]) == 1
    assert capsys.readouterr().out == "1 feeds 1 of 15 unhealthy: epss (failing)\n0 matching no site is overdue\n"

"""Feed ingestion end to end: runner, storage, cursor, health and the sources API."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import IngestError, IngestRun, RawRecord, SourceState
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.sources.http import FeedHTTPError
from bgk_vuln_radar.sources.kev import CisaKev
from bgk_vuln_radar.sources.runner import run_connector

from conftest import FIXTURES, login, sign_in_as

pytestmark = pytest.mark.db

SAMPLE = json.loads((FIXTURES / "kev_sample.json").read_text())


class FakeCisa:
    """Serves a KEV catalog with ETag support; tests change ``doc`` or ``status``."""

    def __init__(self) -> None:
        self.doc = json.loads(json.dumps(SAMPLE))
        self.status = 200

    @property
    def etag(self) -> str:
        return f'"{hash(json.dumps(self.doc, sort_keys=True)) & 0xFFFF:x}"'

    def handler(self, request: httpx.Request) -> httpx.Response:
        if self.status != 200:
            return httpx.Response(self.status)
        if request.headers.get("if-none-match") == self.etag:
            return httpx.Response(304)
        return httpx.Response(200, json=self.doc, headers={"ETag": self.etag})

    def http(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handler))


async def run(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, cisa: FakeCisa):  # type: ignore[no-untyped-def]
    async with cisa.http() as http:
        return await run_connector(CisaKev(), sessionmaker, http, settings)


async def test_records_are_stored_once_and_updated_on_change(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    cisa = FakeCisa()
    first = await run(sessionmaker, settings, cisa)
    assert (first.status, first.records_seen, first.records_changed, first.problems) == ("success", 3, 3, 1)

    unchanged = await run(sessionmaker, settings, cisa)
    assert unchanged.status == "not_modified" and unchanged.records_changed == 0

    cisa.doc["vulnerabilities"][1]["dueDate"] = "2023-11-09"
    changed = await run(sessionmaker, settings, cisa)
    assert (changed.status, changed.records_seen, changed.records_changed) == ("success", 3, 1)

    async with sessionmaker() as db:
        rows = {r.source_id: r for r in (await db.scalars(select(RawRecord))).all()}
        state = await db.get(SourceState, "cisa_kev")
        problems = (await db.scalars(select(IngestError))).all()
    assert set(rows) == {"CVE-2021-44228", "CVE-2023-4966", "CVE-2024-3400"}
    assert rows["CVE-2023-4966"].payload["dueDate"] == "2023-11-09"
    assert rows["CVE-2023-4966"].run_id == changed.run_id
    assert rows["CVE-2021-44228"].run_id == first.run_id, "unchanged rows keep the run that last changed them"
    assert state is not None and state.etag == cisa.etag and state.cursor["count"] == 4
    assert state.records_last_run == 3 and state.lease_until is None
    # The broken entry is quarantined by both runs that downloaded the catalog.
    assert [p.source_id for p in problems] == ["NOT-A-CVE", "NOT-A-CVE"]


async def test_a_failed_run_keeps_the_cursor(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    cisa = FakeCisa()
    await run(sessionmaker, settings, cisa)
    cisa.status = 404
    with pytest.raises(FeedHTTPError):
        await run(sessionmaker, settings, cisa)
    async with sessionmaker() as db:
        state = await db.get(SourceState, "cisa_kev")
        last_run = await db.scalar(select(IngestRun).order_by(IngestRun.id.desc()))
    assert state is not None and state.etag == cisa.etag, "validators of the last good run"
    assert state.consecutive_failures == 1 and "404" in (state.last_error or "")
    assert state.lease_until is None
    assert last_run is not None and last_run.status == "failed"


async def test_one_run_per_source_at_a_time(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings) -> None:
    async with sessionmaker() as db:
        db.add(SourceState(name="cisa_kev", lease_until=utcnow() + timedelta(minutes=5)))
        await db.commit()
    assert (await run(sessionmaker, settings, FakeCisa())).status == "skipped"
    async with sessionmaker() as db:  # a crashed run's lease expires
        await db.execute(update(SourceState).values(lease_until=utcnow() - timedelta(seconds=1)))
        await db.commit()
    assert (await run(sessionmaker, settings, FakeCisa())).status == "success"


async def test_disabled_sources_do_not_run(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings) -> None:
    async with sessionmaker() as db:
        db.add(SourceState(name="cisa_kev", enabled=False))
        await db.commit()
    assert (await run(sessionmaker, settings, FakeCisa())).status == "skipped"


async def test_sources_api_shows_health_and_queues_runs(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    info = await login(client, await make_admin())  # type: ignore[misc]
    sources = (await client.get("/api/sources")).json()
    assert [(s["name"], s["status"]) for s in sources] == [("cisa_kev", "never_run")]

    headers = {"X-CSRF-Token": str(info["csrf_token"])}
    first = await client.post("/api/sources/cisa_kev/run", headers=headers)
    second = await client.post("/api/sources/cisa_kev/run", headers=headers)
    assert (first.status_code, first.json(), second.json()) == (202, {"queued": True}, {"queued": False})
    assert (await client.post("/api/sources/nope/run", headers=headers)).status_code == 404
    async with sessionmaker() as db:
        jobs = (await db.execute(text("SELECT task_name, queue_name, args FROM procrastinate_jobs"))).all()
    assert [tuple(j) for j in jobs] == [("radar.ingest_source", "ingest", {"source": "cisa_kev"})]


async def test_error_details_are_for_admins_only(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    async with sessionmaker() as db:
        db.add(SourceState(name="cisa_kev", consecutive_failures=3, last_error="ConnectError via proxy.bgk-it.de:8080"))
        await db.commit()
    await sign_in_as(client, sessionmaker, settings, name="viewer")
    source = (await client.get("/api/sources")).json()[0]
    assert source["status"] == "failing" and source["last_error"] is None
    assert (await client.get("/api/sources/cisa_kev/runs")).status_code == 403

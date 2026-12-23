"""Feed ingestion end to end: runner, storage, cursor, health and the sources API."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable
from datetime import timedelta
from typing import ClassVar

import httpx
import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import IngestError, IngestRun, RawRecord, SourceState
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.sources import runner
from bgk_vuln_radar.sources.base import Connector, FeedRecord, FetchContext, RecordProblem
from bgk_vuln_radar.sources.http import FeedHTTPError
from bgk_vuln_radar.sources.kev import CisaKev
from bgk_vuln_radar.sources.runner import RunSummary, run_connector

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


class Feeding(Connector):
    """Yields what it was given."""

    name: ClassVar[str] = "test_feeding"
    title: ClassVar[str] = "feeding"
    schedule: ClassVar[str] = "0 * * * *"
    interval: ClassVar[timedelta] = timedelta(hours=1)
    allowed_hosts: ClassVar[frozenset[str]] = frozenset()

    def __init__(self, items: list[FeedRecord | RecordProblem]) -> None:
        self.items = items

    async def fetch(self, ctx: FetchContext) -> AsyncIterator[FeedRecord | RecordProblem]:
        for item in self.items:
            yield item


async def feed(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, items: list[FeedRecord | RecordProblem]
) -> RunSummary:
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(404))) as http:
        return await run_connector(Feeding(items), sessionmaker, http, settings)


async def test_records_the_database_cannot_take_are_quarantined(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    """PostgreSQL stores no NUL and no unpaired surrogate; one such record must not stop the feed."""
    summary = await feed(
        sessionmaker,
        settings,
        [
            FeedRecord("good", {"text": "a \\u0000 in prose is no NUL"}),
            FeedRecord("nul", {"text": "a\x00b"}),
            FeedRecord("surrogate", {"text": "\ud800"}),
            FeedRecord("x" * 201, {"text": "a long ID"}),
            RecordProblem("odd\x00id", "broken \x00 row", "raw \x00 \udc80 data"),
        ],
    )
    assert (summary.status, summary.records_seen, summary.records_changed, summary.problems) == ("success", 1, 1, 4)
    async with sessionmaker() as db:
        stored = (await db.scalars(select(RawRecord.source_id).where(RawRecord.source == "test_feeding"))).all()
        errors = {e.source_id[:9]: e for e in await db.scalars(select(IngestError)) if e.source_id}
    assert stored == ["good"]
    assert "NUL" in errors["nul"].error
    assert "Unicode" in errors["surrogate"].error
    assert "ID" in errors["xxxxxxxxx"].error and len(errors["xxxxxxxxx"].source_id or "") == 200
    odd = errors["odd\\x00id"]
    assert (odd.error, odd.excerpt) == ("broken \\x00 row", "raw \\x00 \\udc80 data")


async def test_a_database_error_in_a_batch_is_recorded(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def failing_store(db: AsyncSession, *args: object) -> tuple[int, list[RecordProblem]]:
        await db.execute(text("SELECT 1 / 0"))
        raise AssertionError("not reached")

    monkeypatch.setattr(runner, "_store", failing_store)
    with pytest.raises(DBAPIError):
        await feed(sessionmaker, settings, [FeedRecord("one", {"n": 1})])
    async with sessionmaker() as db:
        state = await db.get(SourceState, "test_feeding")
        run = await db.scalar(select(IngestRun).where(IngestRun.source == "test_feeding"))
    assert state is not None and state.consecutive_failures == 1 and state.lease_until is None
    assert run is not None and run.status == "failed" and "division by zero" in (run.message or "")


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
    assert [(s["name"], s["status"]) for s in sources] == [
        ("cvelist", "never_run"),
        ("nvd", "never_run"),
        ("cisa_kev", "never_run"),
        ("epss", "never_run"),
        ("ubuntu_oval", "never_run"),
        ("oracle_oval", "never_run"),
        ("almalinux_oval", "never_run"),
        ("rapid7_content", "never_run"),
        ("metasploit", "never_run"),
        ("rapid7_blog", "never_run"),
        ("nuclei", "never_run"),
        ("exploitdb", "never_run"),
        ("euvd", "never_run"),
        ("bsi_wid", "never_run"),
        ("msrc", "never_run"),
        ("news", "never_run"),
    ]
    # NVD's terms ask applications to show this; ENISA's EUVD and BSI are named as the source of their data.
    assert {s["name"]: s["notice"] for s in sources if s["notice"]} == {
        "nvd": "This product uses data from the NVD API but is not endorsed or certified by the NVD.",
        "euvd": "Data from ENISA's EU Vulnerability Database (EUVD), © European Union Agency for Cybersecurity.",
        "bsi_wid": "Advisories of BSI CERT-Bund's Warn- und Informationsdienst (WID), "
        "© Bundesamt für Sicherheit in der Informationstechnik.",
    }

    headers = {"X-CSRF-Token": str(info["csrf_token"])}
    first = await client.post("/api/sources/cisa_kev/run", headers=headers)
    second = await client.post("/api/sources/cisa_kev/run", headers=headers)
    assert (first.status_code, first.json(), second.json()) == (202, {"queued": True}, {"queued": False})
    assert (await client.post("/api/sources/nope/run", headers=headers)).status_code == 404
    async with sessionmaker() as db:
        jobs = (await db.execute(text("SELECT task_name, queue_name, args FROM procrastinate_jobs"))).all()
    assert [tuple(j) for j in jobs] == [("radar.ingest_source", "ingest", {"source": "cisa_kev"})]


async def test_run_now_moves_a_waiting_retry_to_now(
    client: httpx.AsyncClient, make_admin: Callable[..., object], sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    """A failed run's retry waits in the queue and holds the source's queueing lock: Run now moves it."""
    info = await login(client, await make_admin())  # type: ignore[misc]
    headers = {"X-CSRF-Token": str(info["csrf_token"])}
    assert (await client.post("/api/sources/ubuntu_oval/run", headers=headers)).json() == {"queued": True}
    async with sessionmaker() as db:  # as if it had failed twice, with the old 60-hour wait
        await db.execute(text("UPDATE procrastinate_jobs SET scheduled_at = now() + interval '60 hours', attempts = 2"))
        await db.commit()

    async def waiting() -> object:
        sources = (await client.get("/api/sources")).json()
        return next(s for s in sources if s["name"] == "ubuntu_oval")["waiting_until"]

    assert await waiting() is not None
    assert (await client.post("/api/sources/ubuntu_oval/run", headers=headers)).json() == {"queued": True}
    async with sessionmaker() as db:
        due = (await db.execute(text("SELECT count(*) FROM procrastinate_jobs WHERE scheduled_at <= now()"))).scalar()
    assert due == 1 and await waiting() is None
    assert (await client.post("/api/sources/ubuntu_oval/run", headers=headers)).json() == {"queued": False}


async def test_error_details_are_for_admins_only(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    async with sessionmaker() as db:
        db.add(SourceState(name="cisa_kev", consecutive_failures=3, last_error="ConnectError via proxy.bgk-it.de:8080"))
        await db.commit()
    await sign_in_as(client, sessionmaker, settings, name="viewer")
    source = next(s for s in (await client.get("/api/sources")).json() if s["name"] == "cisa_kev")
    assert source["status"] == "failing" and source["last_error"] is None
    assert (await client.get("/api/sources/cisa_kev/runs")).status_code == 403

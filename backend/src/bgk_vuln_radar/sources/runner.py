"""Runs one connector: fetch, store raw records, keep the cursor and the run log.

Guarantees, the same for every source:

- One run per source at a time: a lease in ``source_state``, taken together
  with the run's log entry and renewed with every stored batch. A run that
  stops storing for ``Connector.lease`` is presumed dead (its worker was
  stopped, say); the next run marks it interrupted and goes ahead. The job
  queue frees the source sooner when it finds the run's job abandoned (see
  ``release_source``). An interrupted run counts as a failure of the source.
- Records are upserted in batches, keyed by (source, source_id); a row is only
  rewritten when its content hash changes, so re-running is harmless.
- The cursor and HTTP validators advance only after everything was stored. A
  failed run leaves them as they were, and the next run starts from there;
  a long run (NVD's first) saves its progress with each batch, and the next
  run resumes from that.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import AsyncIterator, Sequence
from dataclasses import asdict, dataclass
from typing import Any

import httpx
import structlog
from sqlalchemy import ColumnElement, or_, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import IngestError, IngestRun, RawRecord, SourceState
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.sources.base import Connector, FeedRecord, FetchContext, RecordProblem
from bgk_vuln_radar.sources.http import FeedClient

INTERRUPTED = "interrupted: the worker stopped during the run"

log = structlog.get_logger(__name__)

BATCH_SIZE = 500
#: Larger records are quarantined instead of stored.
MAX_RECORD_BYTES = 2 * 1024 * 1024
#: The longest record ID the database takes.
MAX_SOURCE_ID = 200
EXCERPT_CHARS = 2000
#: A NUL character in JSON text: ``\u0000`` after an even number of backslashes.
_NUL = re.compile(r"(?<!\\)(?:\\\\)*\\u0000")


@dataclass(frozen=True, slots=True)
class RunSummary:
    source: str
    status: str
    run_id: int | None = None
    records_seen: int = 0
    records_changed: int = 0
    problems: int = 0

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def payload_sha256(payload: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(payload).encode()).hexdigest()


def _unstorable(source_id: str, text: str) -> str | None:
    """Why the database cannot take a record (``text`` is its JSON), or None if it can."""
    if len(text) > MAX_RECORD_BYTES:
        return f"record larger than {MAX_RECORD_BYTES} bytes"
    if not 0 < len(source_id) <= MAX_SOURCE_ID:
        return f"the record ID is empty or longer than {MAX_SOURCE_ID} characters"
    if _NUL.search(text):
        return "the record contains a NUL character, which the database cannot store"
    try:
        text.encode()
    except UnicodeEncodeError:
        return "the record contains invalid Unicode (an unpaired surrogate)"
    return None


def _storable_text(value: str, limit: int) -> str:
    """``value`` as the database takes it: valid UTF-8, no NUL, at most ``limit`` characters."""
    return value.encode("utf-8", "backslashreplace").decode().replace("\x00", "\\x00")[:limit]


async def _batches(
    items: AsyncIterator[FeedRecord | RecordProblem], size: int
) -> AsyncIterator[list[FeedRecord | RecordProblem]]:
    batch: list[FeedRecord | RecordProblem] = []
    async for item in items:
        batch.append(item)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch


async def _interrupt(db: AsyncSession, source: str, *where: ColumnElement[bool]) -> int:
    """Mark runs of ``source`` that are still "running" (and match ``where``) as interrupted.

    Each one counts as a failure of the source, so a worker that keeps dying in
    the middle of a run shows on the Sources page.

    Returns:
        How many runs were marked.
    """
    result = await db.execute(
        update(IngestRun)
        .where(IngestRun.source == source, IngestRun.status == "running", *where)
        .values(status="failed", finished_at=utcnow(), message=INTERRUPTED)
        .returning(IngestRun.id)
    )
    marked = len(result.all())
    if marked:
        await db.execute(
            update(SourceState)
            .where(SourceState.name == source)
            .values(consecutive_failures=SourceState.consecutive_failures + marked, last_error=INTERRUPTED)
        )
    return marked


async def _start_run(
    db: AsyncSession, connector: Connector, job_id: int | None
) -> tuple[SourceState, IngestRun] | None:
    """Take the source and log the new run, or return None if another run holds it or it is disabled."""
    await db.execute(pg_insert(SourceState).values(name=connector.name).on_conflict_do_nothing())
    now = utcnow()
    result = await db.execute(
        update(SourceState)
        .where(
            SourceState.name == connector.name,
            SourceState.enabled.is_(True),
            or_(SourceState.lease_until.is_(None), SourceState.lease_until < now),
        )
        .values(lease_until=now + connector.lease, last_attempt_at=now)
        .returning(SourceState.name)
    )
    if result.scalar_one_or_none() is None:
        await db.commit()
        return None
    # The source was free, so a run still marked as running is dead.
    await _interrupt(db, connector.name)
    # In the lease's transaction: whoever holds the lease has its run logged.
    run = IngestRun(source=connector.name, status="running", job_id=job_id)
    db.add(run)
    state = await db.get(SourceState, connector.name, populate_existing=True)
    # No transaction stays open while the connector downloads.
    await db.commit()
    return None if state is None else (state, run)


async def _store(
    db: AsyncSession, source: str, run_id: int, records: Sequence[FeedRecord]
) -> tuple[int, list[RecordProblem]]:
    """Upsert ``records``; returns how many were new or changed, and those it could not store."""
    rows: dict[str, dict[str, Any]] = {}
    problems: list[RecordProblem] = []
    now = utcnow()
    for record in records:
        text = canonical_json(record.payload)
        problem = _unstorable(record.source_id, text)
        if problem is not None:
            problems.append(RecordProblem(record.source_id, problem, text[:200]))
            continue
        # The last occurrence wins: one statement must not touch a row twice.
        rows[record.source_id] = {
            "source": source,
            "source_id": record.source_id,
            "payload": record.payload,
            "sha256": hashlib.sha256(text.encode()).hexdigest(),
            "modified_at": record.modified_at,
            "fetched_at": now,
            "run_id": run_id,
        }
    if not rows:
        return 0, problems
    insert = pg_insert(RawRecord).values(list(rows.values()))
    upsert = insert.on_conflict_do_update(
        index_elements=[RawRecord.source, RawRecord.source_id],
        set_={
            "payload": insert.excluded.payload,
            "sha256": insert.excluded.sha256,
            "modified_at": insert.excluded.modified_at,
            "fetched_at": insert.excluded.fetched_at,
            "run_id": insert.excluded.run_id,
        },
        # Unchanged rows are not touched, so RETURNING lists only new and changed ones.
        where=RawRecord.sha256 != insert.excluded.sha256,
    ).returning(RawRecord.source_id)
    changed = len((await db.execute(upsert)).all())
    return changed, problems


async def run_connector(
    connector: Connector,
    sessionmaker: async_sessionmaker[AsyncSession],
    http: httpx.AsyncClient,
    settings: Settings,
    *,
    job_id: int | None = None,
    batch_size: int = BATCH_SIZE,
) -> RunSummary:
    """Run ``connector`` once and record the outcome.

    ``job_id`` is the queue job doing the run, if any.

    Raises:
        Whatever the connector raised, after the failure was recorded; the job
        queue decides about retrying.
    """
    bound = log.bind(source=connector.name)
    async with sessionmaker() as db:
        started = await _start_run(db, connector, job_id)
        if started is None:
            bound.info("ingest.skipped", reason="disabled or already running")
            return RunSummary(connector.name, "skipped")
        state, run = started
        run_id = run.id  # a rollback expires ``run``, and reloading it is not possible here
        ctx = FetchContext(
            client=FeedClient(http, connector.allowed_hosts, auth_headers=connector.auth_headers(settings)),
            etag=state.etag,
            last_modified=state.last_modified,
            cursor=dict(state.cursor or {}),
            staging_dir=settings.feed_staging_dir,
            settings=settings,
        )
        bound = bound.bind(run_id=run_id)
        bound.info("ingest.started")
        try:
            await connector.prepare(db)
            await db.commit()  # no transaction stays open during the download
            async for batch in _batches(connector.fetch(ctx), batch_size):
                records = [item for item in batch if isinstance(item, FeedRecord)]
                problems = [item for item in batch if isinstance(item, RecordProblem)]
                changed, refused = await _store(db, connector.name, run_id, records)
                problems.extend(refused)
                for problem in problems:
                    db.add(
                        IngestError(
                            run_id=run_id,
                            source=connector.name,
                            source_id=_storable_text(problem.source_id, MAX_SOURCE_ID) if problem.source_id else None,
                            error=_storable_text(problem.error, 2000),
                            excerpt=_storable_text(problem.excerpt, EXCERPT_CHARS),
                        )
                    )
                run.records_seen += len(records) - len(refused)
                run.records_changed += changed
                run.problems += len(problems)
                # Still alive: keep the source for this run.
                state.lease_until = utcnow() + connector.lease
                if ctx.progress is not None:
                    state.cursor = dict(ctx.progress)
                await db.commit()
        except Exception as exc:
            await db.rollback()
            await _record_failure(db, connector.name, run_id, exc)
            bound.warning("ingest.failed", error=repr(exc))
            raise

        now = utcnow()
        state.etag = ctx.etag
        state.last_modified = ctx.last_modified
        state.cursor = ctx.cursor
        state.last_success_at = now
        state.consecutive_failures = 0
        state.last_error = None
        state.lease_until = None
        if not ctx.not_modified:
            state.records_last_run = run.records_seen
        if run.records_changed:
            state.last_changed_at = now
        run.status = "not_modified" if ctx.not_modified else "success"
        run.finished_at = now
        await db.commit()
        summary = RunSummary(connector.name, run.status, run_id, run.records_seen, run.records_changed, run.problems)
        bound.info("ingest.finished", **summary.as_dict())
        return summary


async def _record_failure(db: AsyncSession, source: str, run_id: int, exc: BaseException) -> None:
    message = _storable_text(f"{type(exc).__name__}: {exc}", 2000)
    now = utcnow()
    await db.execute(
        update(SourceState)
        .where(SourceState.name == source)
        .values(
            consecutive_failures=SourceState.consecutive_failures + 1,
            last_error=message,
            lease_until=None,
        )
    )
    await db.execute(
        update(IngestRun).where(IngestRun.id == run_id).values(status="failed", finished_at=now, message=message)
    )
    await db.commit()


async def release_source(db: AsyncSession, source: str, job_id: int) -> bool:
    """Free ``source`` if the run of job ``job_id`` still holds it: the job's worker died.

    The run is marked interrupted. A run started since, after the dead run's
    lease ran out, keeps the source.

    Returns:
        Whether the job's run held the source.
    """
    if not await _interrupt(db, source, IngestRun.job_id == job_id):
        return False
    await db.execute(update(SourceState).where(SourceState.name == source).values(lease_until=None))
    return True

"""Runs one connector: fetch, store raw records, keep the cursor and the run log.

Guarantees, the same for every source:

- One run per source at a time (a lease in ``source_state``; a crashed run's
  lease expires after ``Connector.max_runtime``).
- Records are upserted in batches, keyed by (source, source_id); a row is only
  rewritten when its content hash changes, so re-running is harmless.
- The cursor and HTTP validators advance only after everything was stored. A
  failed run leaves them as they were, and the next run starts from there.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import AsyncIterator, Sequence
from dataclasses import asdict, dataclass
from typing import Any

import httpx
import structlog
from sqlalchemy import or_, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import IngestError, IngestRun, RawRecord, SourceState
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.sources.base import Connector, FeedRecord, FetchContext, RecordProblem
from bgk_vuln_radar.sources.http import FeedClient

log = structlog.get_logger(__name__)

BATCH_SIZE = 500
#: Larger records are quarantined instead of stored.
MAX_RECORD_BYTES = 2 * 1024 * 1024
EXCERPT_CHARS = 2000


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


async def _acquire_lease(db: AsyncSession, connector: Connector) -> SourceState | None:
    """Take the source for this run, or return None if another run holds it or it is disabled."""
    await db.execute(pg_insert(SourceState).values(name=connector.name).on_conflict_do_nothing())
    now = utcnow()
    result = await db.execute(
        update(SourceState)
        .where(
            SourceState.name == connector.name,
            SourceState.enabled.is_(True),
            or_(SourceState.lease_until.is_(None), SourceState.lease_until < now),
        )
        .values(lease_until=now + connector.max_runtime, last_attempt_at=now)
        .returning(SourceState.name)
    )
    acquired = result.scalar_one_or_none() is not None
    await db.commit()
    if not acquired:
        return None
    return await db.get(SourceState, connector.name, populate_existing=True)


async def _store(
    db: AsyncSession, source: str, run_id: int, records: Sequence[FeedRecord]
) -> tuple[int, list[RecordProblem]]:
    """Upsert ``records``; returns how many were new or changed, and the oversized ones."""
    rows: dict[str, dict[str, Any]] = {}
    problems: list[RecordProblem] = []
    now = utcnow()
    for record in records:
        text = canonical_json(record.payload)
        if len(text) > MAX_RECORD_BYTES:
            problems.append(RecordProblem(record.source_id, f"record larger than {MAX_RECORD_BYTES} bytes", text[:200]))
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
    batch_size: int = BATCH_SIZE,
) -> RunSummary:
    """Run ``connector`` once and record the outcome.

    Raises:
        Whatever the connector raised, after the failure was recorded; the job
        queue decides about retrying.
    """
    bound = log.bind(source=connector.name)
    async with sessionmaker() as db:
        state = await _acquire_lease(db, connector)
        if state is None:
            bound.info("ingest.skipped", reason="disabled or already running")
            return RunSummary(connector.name, "skipped")

        run = IngestRun(source=connector.name, status="running")
        db.add(run)
        await db.commit()
        ctx = FetchContext(
            client=FeedClient(http, connector.allowed_hosts, auth_headers=connector.auth_headers(settings)),
            etag=state.etag,
            last_modified=state.last_modified,
            cursor=dict(state.cursor or {}),
        )
        bound = bound.bind(run_id=run.id)
        bound.info("ingest.started")
        try:
            async for batch in _batches(connector.fetch(ctx), batch_size):
                records = [item for item in batch if isinstance(item, FeedRecord)]
                problems = [item for item in batch if isinstance(item, RecordProblem)]
                changed, oversized = await _store(db, connector.name, run.id, records)
                problems.extend(oversized)
                for problem in problems:
                    db.add(
                        IngestError(
                            run_id=run.id,
                            source=connector.name,
                            source_id=problem.source_id,
                            error=problem.error[:2000],
                            excerpt=problem.excerpt[:EXCERPT_CHARS],
                        )
                    )
                run.records_seen += len(records) - len(oversized)
                run.records_changed += changed
                run.problems += len(problems)
                await db.commit()
        except Exception as exc:
            await db.rollback()
            await _record_failure(db, connector.name, run.id, exc)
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
        summary = RunSummary(connector.name, run.status, run.id, run.records_seen, run.records_changed, run.problems)
        bound.info("ingest.finished", **summary.as_dict())
        return summary


async def _record_failure(db: AsyncSession, source: str, run_id: int, exc: BaseException) -> None:
    message = f"{type(exc).__name__}: {exc}"[:2000]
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

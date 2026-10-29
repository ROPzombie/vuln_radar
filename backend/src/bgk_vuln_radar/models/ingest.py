"""Bookkeeping for feed ingestion: per-source state, runs, problems, raw records."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, Identity, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from bgk_vuln_radar.models.base import Base, utcnow

RUN_STATUSES = ("running", "success", "not_modified", "failed", "skipped")


class SourceState(Base):
    """Where a source's last successful fetch ended, and how healthy it is."""

    __tablename__ = "source_state"

    name: Mapped[str] = mapped_column(String(40), primary_key=True)
    enabled: Mapped[bool] = mapped_column(default=True)
    #: Connector-specific position, e.g. the last ``lastModified`` timestamp seen.
    cursor: Mapped[dict[str, Any]] = mapped_column(default=dict)
    #: HTTP validators of the last full download, for conditional requests.
    etag: Mapped[str | None] = mapped_column(String(256))
    last_modified: Mapped[str | None] = mapped_column(String(64))
    #: A run holds the source until this time; a crashed run frees it when it passes.
    lease_until: Mapped[datetime | None]
    last_attempt_at: Mapped[datetime | None]
    last_success_at: Mapped[datetime | None]
    #: Last successful run that stored new or changed records.
    last_changed_at: Mapped[datetime | None]
    consecutive_failures: Mapped[int] = mapped_column(default=0)
    last_error: Mapped[str | None] = mapped_column(Text)
    #: Records seen by the last run that downloaded data (not counting "not modified").
    records_last_run: Mapped[int | None]
    #: The latest successful ingest run whose records are normalised; None: none are
    #: (after an update that brought the normaliser, all stored records are due).
    normalized_through: Mapped[int | None] = mapped_column(BigInteger)
    #: The version of the normaliser that normalised all stored records (``normalize/runner.py``);
    #: an older one than the code's makes the worker normalise them all again.
    normalizer_version: Mapped[int] = mapped_column(default=1, server_default="1")
    #: Odd from the start of a normalisation of all records until it is done (also after one stopped
    #: short), even after: what one brings is a correction of old data, not news (``matching/engine.py``).
    generation: Mapped[int] = mapped_column(default=0, server_default="0")


class IngestRun(Base):
    __tablename__ = "ingest_run"
    __table_args__ = (
        CheckConstraint(f"status IN {RUN_STATUSES!r}", name="status"),
        Index("ix_ingest_run_source_started", "source", "started_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    source: Mapped[str] = mapped_column(String(40))
    started_at: Mapped[datetime] = mapped_column(default=utcnow)
    finished_at: Mapped[datetime | None]
    status: Mapped[str] = mapped_column(String(16), default="running")
    records_seen: Mapped[int] = mapped_column(default=0)
    records_changed: Mapped[int] = mapped_column(default=0)
    problems: Mapped[int] = mapped_column(default=0)
    message: Mapped[str | None] = mapped_column(Text)
    #: The queue job that does the run; None for a run started on the command line.
    job_id: Mapped[int | None] = mapped_column(BigInteger)


class IngestError(Base):
    """A record the connector could not use. Kept for review; the run goes on."""

    __tablename__ = "ingest_error"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("ingest_run.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(40))
    source_id: Mapped[str | None] = mapped_column(String(200))
    error: Mapped[str] = mapped_column(Text)
    #: The start of the offending data, truncated.
    excerpt: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class RawRecord(Base):
    """A record exactly as the source delivered it.

    Kept so that normalisation and matching can be re-run after an improvement
    without downloading everything again. A row only changes when the content
    changes (``sha256``), so ``fetched_at`` and ``run_id`` say when it last did.
    """

    __tablename__ = "raw_record"
    __table_args__ = (Index("ix_raw_record_source_fetched", "source", "fetched_at"),)

    source: Mapped[str] = mapped_column(String(40), primary_key=True)
    source_id: Mapped[str] = mapped_column(String(200), primary_key=True)
    #: Modification time stated by the source, if it states one.
    modified_at: Mapped[datetime | None]
    fetched_at: Mapped[datetime] = mapped_column(default=utcnow)
    sha256: Mapped[str] = mapped_column(String(64))
    run_id: Mapped[int | None] = mapped_column(ForeignKey("ingest_run.id", ondelete="SET NULL"), index=True)
    payload: Mapped[dict[str, Any]]

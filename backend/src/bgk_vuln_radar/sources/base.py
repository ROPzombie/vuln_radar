"""The contract every feed connector implements.

A connector only fetches and splits a feed into records. Storing them, keeping
the cursor, retrying and health tracking are done by ``sources/runner.py``, the
same way for every source.
"""

from __future__ import annotations

import tempfile
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar

from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.sources.http import FeedClient


class FeedFormatError(Exception):
    """The feed answered, but not with data of the expected shape.

    The run fails and nothing is stored, rather than storing garbage.
    """


@dataclass(frozen=True, slots=True)
class FeedRecord:
    """One record as delivered by the source, e.g. one CVE or one KEV entry."""

    source_id: str
    payload: dict[str, Any]
    modified_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class RecordProblem:
    """A record the connector had to skip. Stored in ``ingest_error`` for review."""

    source_id: str | None
    error: str
    excerpt: str = ""


@dataclass
class FetchContext:
    """What a connector may read and update during one run.

    ``etag``, ``last_modified`` and ``cursor`` start with the values the last
    successful run left behind. Changes are saved only if this run succeeds;
    a long run sets ``progress`` instead, a cursor from which a failed run
    resumes, saved with the next batch stored (the records yielded before it
    are stored by then). ``staging_dir`` takes files too large for memory; a
    connector names its files after itself and deletes them. ``settings``
    holds the credentials of connectors that use an API client of their own
    (Rapid7's content) and tells others whether they have a key (NVD).
    """

    client: FeedClient
    etag: str | None = None
    last_modified: str | None = None
    cursor: dict[str, Any] = field(default_factory=dict)
    progress: dict[str, Any] | None = None
    not_modified: bool = False
    staging_dir: Path = field(default_factory=lambda: Path(tempfile.gettempdir()))
    settings: Settings | None = None

    def mark_not_modified(self) -> None:
        """The source has nothing new since the last run (HTTP 304 or equivalent)."""
        self.not_modified = True


class Connector(ABC):
    """Base class of all connectors. Subclasses set the class attributes."""

    #: Stable identifier, used in the database and in job locks.
    name: ClassVar[str]
    title: ClassVar[str]
    #: Cron expression (UTC) for the periodic run.
    schedule: ClassVar[str]
    #: Expected time between successful runs; health is judged against it.
    interval: ClassVar[timedelta]
    #: Hosts this connector may contact, redirects included. HTTPS only.
    allowed_hosts: ClassVar[frozenset[str]]
    #: A run stores a batch at least this often; one that does not is presumed dead
    #: (its worker was stopped, say), and the source is free for the next run.
    lease: ClassVar[timedelta] = timedelta(minutes=15)
    #: Every run delivers about as many records as the last (a full snapshot), so
    #: far fewer than usual hint at a damaged feed (``sources/health.py``).
    steady_volume: ClassVar[bool] = True
    #: What the feed's terms ask applications that use it to show; the Sources page shows it.
    notice: ClassVar[str] = ""

    @classmethod
    def auth_headers(cls, settings: Settings) -> dict[str, dict[str, str]]:
        """Credentials per host, e.g. ``{"api.github.com": {"Authorization": ...}}``.

        Attached only to requests for that exact host, never across redirects.
        """
        del settings
        return {}

    async def prepare(self, db: AsyncSession) -> None:
        """Read what this run needs from the database before fetching (by default nothing).

        The distro feeds read here which releases the inventory has.
        """
        del db

    @abstractmethod
    def fetch(self, ctx: FetchContext) -> AsyncIterator[FeedRecord | RecordProblem]:
        """Yield the records that are new or changed since ``ctx`` was saved.

        Raise :class:`FeedFormatError` (or let HTTP errors propagate) to fail
        the run; yield :class:`RecordProblem` to skip a single bad record.
        """

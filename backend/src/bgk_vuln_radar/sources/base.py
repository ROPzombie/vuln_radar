"""The contract every feed connector implements.

A connector only fetches and splits a feed into records. Storing them, keeping
the cursor, retrying and health tracking are done by ``sources/runner.py``, the
same way for every source.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, ClassVar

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
    successful run left behind. Changes are saved only if this run succeeds.
    """

    client: FeedClient
    etag: str | None = None
    last_modified: str | None = None
    cursor: dict[str, Any] = field(default_factory=dict)
    not_modified: bool = False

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
    #: A run that takes longer is presumed dead and the source is freed.
    max_runtime: ClassVar[timedelta] = timedelta(hours=1)

    @classmethod
    def auth_headers(cls, settings: Settings) -> dict[str, dict[str, str]]:
        """Credentials per host, e.g. ``{"api.github.com": {"Authorization": ...}}``.

        Attached only to requests for that exact host, never across redirects.
        """
        del settings
        return {}

    @abstractmethod
    def fetch(self, ctx: FetchContext) -> AsyncIterator[FeedRecord | RecordProblem]:
        """Yield the records that are new or changed since ``ctx`` was saved.

        Raise :class:`FeedFormatError` (or let HTTP errors propagate) to fail
        the run; yield :class:`RecordProblem` to skip a single bad record.
        """

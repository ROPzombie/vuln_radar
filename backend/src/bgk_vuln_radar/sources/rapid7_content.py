"""Rapid7's vulnerability content: what InsightVM can detect (docs/PLAN.md, section 5).

InsightVM's Cloud Integration API (v4) lists the vulnerability definitions
behind its checks, read through pyR7ivm with the radar's Rapid7 key: about
550,000, often several per CVE (one per distribution or product). Each names
its CVEs, the date Rapid7 added it (from then on InsightVM can detect them) and
the public exploits Rapid7 knows (Metasploit modules, Exploit-DB entries).

The catalog is read in slices by modification date, page by page. On
2026-10-25 the API counted 548,939 definitions, and paging through all of it
delivered 404,359. Two reasons: the API counts definitions it never returns (on
2023-01-27, a day of bulk edits, 23,809 of 23,829: retired checks, presumably),
and a page holding nothing else comes back empty, which pyR7ivm's iterator
takes for the end, losing the pages after it. So each slice is counted (one
record), halved while it holds more than ``MAX_SLICE``, and its pages are
requested by number, empty ones included. A single day with more than
``MAX_SLICE`` is sliced by publication date the same way (Rapid7 edits checks
in bulk: 362,658 were modified in 2026); its definitions without one come with
a walk over the whole day. What the API counts and never delivers is one
problem of the run; no retry can fetch it, so it does not hold up the cursor.

The first run reads the whole catalog; later runs read what changed since two
days before the last run: ``modified`` is a date, and a definition changed
later on a day already read carries that day's date.

Only the fields the radar uses are stored: descriptions, references, links and
the PCI and CVSS component fields make up most of a record, and the texts come
from the CVE list anyway.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from datetime import date, timedelta
from itertools import islice
from typing import Any, ClassVar

from pyr7ivm.cloud import InsightVM

from bgk_vuln_radar import __version__
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.normalize.cve5 import parse_datetime
from bgk_vuln_radar.sources.base import Connector, FeedRecord, FetchContext, RecordProblem

FEED = "rapid7_content"
#: The search endpoint of the Cloud Integration API.
PATH = "v4/integration/vulnerabilities"
#: The only fields stored; exploits without their descriptions.
_FIELDS = (
    "id",
    "title",
    "cves",
    "categories",
    "added",
    "modified",
    "published",
    "severity",
    "cvss_v3_score",
    "cvss_v3_vector",
)
_EXPLOIT_FIELDS = ("source", "id", "name", "rank", "skill_level")
PAGE = 500
#: Changes are read from this long before the last run on.
OVERLAP = timedelta(days=2)
#: The most definitions read by page number (the API pages by number up to 10,000); larger slices
#: are halved, down to a single day.
MAX_SLICE = 10_000
#: The first run reads definitions modified from this day on.
EARLIEST = date(1990, 1, 1)
#: A day sliced by publication date: published from this day on.
EARLIEST_PUBLISHED = date(1970, 1, 1)


class Rapid7Content(Connector):
    name: ClassVar[str] = FEED
    title: ClassVar[str] = "Rapid7 vulnerability content"
    schedule: ClassVar[str] = "25 */6 * * *"
    interval: ClassVar[timedelta] = timedelta(hours=6)
    #: pyR7ivm talks to the region's API host itself, and sends the key only to Rapid7.
    allowed_hosts: ClassVar[frozenset[str]] = frozenset()
    steady_volume: ClassVar[bool] = False

    def __init__(self, client: Callable[..., Any] = InsightVM) -> None:
        self._client = client

    async def fetch(self, ctx: FetchContext) -> AsyncIterator[FeedRecord | RecordProblem]:
        settings = ctx.settings
        if settings is None or settings.rapid7_api_key is None:
            raise RuntimeError("no Rapid7 API key configured (secrets/rapid7_api_key is empty)")
        today = utcnow().date()
        # The day of the last run. (Runs before slicing, whose reads ended early, kept "modified_since"
        # instead: the first run with slicing reads everything again.)
        since = ctx.cursor.get("complete_through")
        start = date.fromisoformat(since) - OVERLAP if isinstance(since, str) else EARLIEST
        ivm = await asyncio.to_thread(
            self._client,
            settings.rapid7_api_key.get_secret_value(),
            settings.rapid7_region,
            vendor="BGK IT",
            product="bgk-vuln-radar",
            build=__version__,
        )
        try:
            counted = delivered = 0
            withheld: list[tuple[int, str]] = []  # (definitions counted and not delivered, slice)
            slices = [(start, today + timedelta(days=2))]
            while slices:
                low, high = slices.pop()
                expression = _between("modified", low, high)
                total = await asyncio.to_thread(_count, ivm, expression)
                if total > MAX_SLICE and (high - low).days > 1:
                    middle = low + timedelta(days=(high - low).days // 2)
                    slices += [(middle, high), (low, middle)]  # the older half first
                    continue
                if total == 0:
                    continue
                delivery = _Delivery()
                if total > MAX_SLICE:  # a single day
                    async for record in _by_publication(ivm, expression, today, delivery):
                        yield record
                    if delivery.dated < total:  # some without a publication date: the whole day at once
                        async for record in _walk(ivm, expression, delivery):
                            yield record
                else:
                    async for record in _pages(ivm, expression, total, delivery):
                        yield record
                counted, delivered = counted + total, delivered + delivery.count
                if delivery.count < total:
                    withheld.append((total - delivery.count, f"{low} to {high - timedelta(days=1)}"))
            if withheld:
                most = ", ".join(f"{n} modified {span}" for n, span in sorted(withheld, reverse=True)[:5])
                yield RecordProblem(
                    None, f"Rapid7 counts {counted} definitions and delivered {delivered}; not delivered: {most}"
                )
            if since is None:
                catalog = await asyncio.to_thread(_count, ivm, None)
                if counted < catalog:
                    yield RecordProblem(
                        None, f"the catalog holds {catalog} definitions, {counted} of them modified {start} to {today}"
                    )
        finally:
            await asyncio.to_thread(ivm.close)
        ctx.cursor.pop("modified_since", None)
        ctx.cursor["complete_through"] = today.isoformat()


@dataclass(slots=True)
class _Delivery:
    """What the searches of one slice delivered."""

    #: Distinct, should a definition come twice.
    names: set[str] = field(default_factory=set)
    unnamed: int = 0
    #: For a day sliced by publication date: its definitions that have one.
    dated: int = 0

    @property
    def count(self) -> int:
        return len(self.names) + self.unnamed

    def take(self, item: object) -> FeedRecord | RecordProblem:
        record = _record(item)
        if isinstance(record, FeedRecord):
            self.names.add(record.source_id)
        else:
            self.unnamed += 1
        return record


async def _pages(
    ivm: Any, expression: str, total: int, delivery: _Delivery
) -> AsyncIterator[FeedRecord | RecordProblem]:
    """A slice of up to ``MAX_SLICE`` definitions, page by page, empty pages included."""
    for number in range(-(-total // PAGE)):
        items, _ = await asyncio.to_thread(_page, ivm, expression, number, PAGE)
        if len(items) < min(PAGE, total - number * PAGE):  # short: once more, in case it was a hiccup
            again, _ = await asyncio.to_thread(_page, ivm, expression, number, PAGE)
            items = again if len(again) > len(items) else items
        for item in items:
            yield delivery.take(item)


async def _walk(ivm: Any, expression: str, delivery: _Delivery) -> AsyncIterator[FeedRecord | RecordProblem]:
    """A search of any size, with pyR7ivm's iterator and the API's cursor; it ends at an empty page."""
    search = ivm.vulnerabilities.search(expression, size=PAGE)
    while page := await asyncio.to_thread(_next_page, search):
        for item in page:
            yield delivery.take(item)


async def _by_publication(
    ivm: Any, day: str, today: date, delivery: _Delivery
) -> AsyncIterator[FeedRecord | RecordProblem]:
    """The definitions of one modification day (``day``, its expression), sliced by publication date."""
    slices = [(EARLIEST_PUBLISHED, today + timedelta(days=2))]
    first = True
    while slices:
        low, high = slices.pop()
        expression = f"{day} && {_between('published', low, high)}"
        total = await asyncio.to_thread(_count, ivm, expression)
        if first:
            delivery.dated, first = total, False
        if total > MAX_SLICE and (high - low).days > 1:
            middle = low + timedelta(days=(high - low).days // 2)
            slices += [(middle, high), (low, middle)]
            continue
        if total > MAX_SLICE:  # a single publication day, too
            async for record in _walk(ivm, expression, delivery):
                yield record
        elif total:
            async for record in _pages(ivm, expression, total, delivery):
                yield record


def _between(name: str, low: date, high: date) -> str:
    """``name`` on ``low`` up to the day before ``high``; noon bounds, since Rapid7's dates are midnights."""
    return f"{name} > {low - timedelta(days=1)}T12:00:00Z && {name} < {high - timedelta(days=1)}T12:00:00Z"


def _page(ivm: Any, expression: str | None, number: int, size: int) -> tuple[list[Any], int]:
    """Page ``number`` of a search, sorted by ID, and the API's count. pyR7ivm has no call for one page
    by number, so this uses its request method, as its iterator does."""
    response = ivm._request(
        "POST",
        PATH,
        params={"page": number, "size": size, "sort": "id,ASC"},
        json={"vulnerability": expression} if expression else {},
        idempotent=True,
    )
    body = response.json()
    return list(body.get("data") or []), int((body.get("metadata") or {}).get("totalResources") or 0)


def _count(ivm: Any, expression: str | None) -> int:
    """How many definitions a search matches; fetches one."""
    return _page(ivm, expression, 0, 1)[1]


def _next_page(search: Any) -> list[Any]:
    return list(islice(search, PAGE))


def _record(item: object) -> FeedRecord | RecordProblem:
    if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"].strip():
        return RecordProblem(None, "a vulnerability definition without an ID", repr(item)[:300])
    source_id = item["id"].strip()
    payload = {name: item.get(name) for name in _FIELDS} | {"id": source_id}
    payload["exploits"] = [
        {name: exploit.get(name) for name in _EXPLOIT_FIELDS}
        for exploit in item.get("exploits") or []
        if isinstance(exploit, dict)
    ]
    return FeedRecord(source_id, payload, parse_datetime(item.get("modified")))

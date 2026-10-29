"""ENISA's EU Vulnerability Database: each CVE's EUVD ID, and since when ENISA lists it as exploited.

``/api/search`` (public, no key) pages through all records, 100 a page, the
newest EUVD IDs first. Checked 2026-10-27: 413,797 records, about 770 published
and 3,100 updated a day; the exploited ones (1,774) are all of CISA KEV and 16
more, which count as exploited the same way (decided 2026-10-27).

ENISA limits the rate of requests: on 2026-10-27 it answered 403 after 433
pages at one every 1.6 seconds (a 429 counts the same once the client's
retries could not get past it). So the first walk takes 300 pages a run, two
seconds apart (about 12 minutes), and goes on in the next run two hours later:
about a day and a half for all pages. A 403 or 429 after the first page of a run
ends the run early, as such a limit, and the next run goes on where it stopped;
one on its first page fails it (ENISA refuses the host). The walk saves its
progress with each stored batch, so a failed one goes on where it stopped too.
New records come first, so a walk reads some twice and misses none. Later runs
read the records updated since the day the last run began (the API filters by
days); after a gap of more than 30 days all pages are walked again. A record
keeps its EUVD ID, its CVEs and ``exploitedSince``: the CVE list has
descriptions, scores and products already. Records without a CVE are left out:
the radar's data is about CVEs.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, date, datetime, timedelta
from typing import Any, ClassVar
from urllib.parse import urlencode

import structlog

from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.normalize.cve5 import parse_datetime
from bgk_vuln_radar.sources.base import Connector, FeedFormatError, FeedRecord, FetchContext, RecordProblem
from bgk_vuln_radar.sources.http import FeedError, FeedHTTPError

FEED = "euvd"
HOST = "euvdservices.enisa.europa.eu"
log = structlog.get_logger(__name__)

_EUVD = re.compile(r"^EUVD-\d{4}-\d{1,9}$")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
#: ``Oct 26, 2026, 12:00:00 AM``, as the API writes times.
_TIME = re.compile(r"^([A-Z][a-z]{2}) (\d{1,2}), (\d{4}), (\d{1,2}):(\d{2}):(\d{2}) ([AP]M)$")
_MONTHS = {name: number for number, name in enumerate(("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec").split(), 1)}


def euvd_time(value: object) -> datetime | None:
    """``Oct 26, 2026, 12:00:00 AM`` (UTC), or None."""
    match = _TIME.match(value.strip()) if isinstance(value, str) else None
    if match is None or match.group(1) not in _MONTHS:
        return None
    month, day, year, hour, minute, second, half = match.groups()
    hour_24 = int(hour) % 12 + (12 if half == "PM" else 0)
    try:
        return datetime(int(year), _MONTHS[month], int(day), hour_24, int(minute), int(second), tzinfo=UTC)
    except ValueError:
        return None


def _excerpt(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False)[:500]
    except TypeError, ValueError:
        return repr(value)[:500]


def record(item: object) -> FeedRecord | RecordProblem | None:
    """What the radar keeps of one record; None for one without a CVE."""
    euvd_id = item.get("id") if isinstance(item, dict) else None
    if not isinstance(item, dict) or not isinstance(euvd_id, str) or not _EUVD.match(euvd_id):
        return RecordProblem(None, "a record without a valid EUVD ID", _excerpt(item))
    cves = sorted({cve.upper() for cve in _CVE.findall(str(item.get("aliases") or ""))})
    if not cves:
        return None
    exploited = euvd_time(item.get("exploitedSince"))
    payload = {"cves": cves, "exploited_since": exploited.date().isoformat() if exploited else None}
    return FeedRecord(source_id=euvd_id, payload=payload, modified_at=euvd_time(item.get("dateUpdated")))


class EuvdVulnerabilities(Connector):
    name: ClassVar[str] = FEED
    title: ClassVar[str] = "ENISA EUVD"
    notice: ClassVar[str] = (
        "Data from ENISA's EU Vulnerability Database (EUVD), © European Union Agency for Cybersecurity."
    )
    schedule: ClassVar[str] = "20 */2 * * *"
    interval: ClassVar[timedelta] = timedelta(hours=2)
    allowed_hosts: ClassVar[frozenset[str]] = frozenset({HOST})
    #: The first load walks 30,000 records a run; later runs bring the day's changes.
    steady_volume: ClassVar[bool] = False

    URL: ClassVar[str] = f"https://{HOST}/api/search"
    #: The most the API returns a page.
    PAGE: ClassVar[int] = 100
    #: A page is about 150 kB.
    MAX_PAGE_BYTES: ClassVar[int] = 8 * 1024 * 1024
    PAUSE: ClassVar[float] = 2.0
    #: Pages a run of a walk reads; the next run goes on (ENISA's limit, see above).
    WALK_PAGES: ClassVar[int] = 300
    #: How ENISA answers too many requests.
    THROTTLED: ClassVar[frozenset[int]] = frozenset({403, 429})
    #: Longer gaps are read by walking all records again.
    MAX_GAP: ClassVar[timedelta] = timedelta(days=30)
    #: A walk logs its progress every so many pages (about three minutes).
    LOG_EVERY: ClassVar[int] = 100

    def __init__(self, sleep: Callable[[float], Awaitable[None]] = asyncio.sleep) -> None:
        self._sleep = sleep

    async def fetch(self, ctx: FetchContext) -> AsyncIterator[FeedRecord | RecordProblem]:
        walk = ctx.cursor.get("walk")
        since = _day(ctx.cursor.get("since"))
        now = utcnow()
        window: tuple[date, date] | None
        if isinstance(walk, dict) and (started := parse_datetime(walk.get("started"))) is not None:
            # A walk that failed: on from the page its progress names.
            saved = walk.get("page")
            window, page = None, saved if isinstance(saved, int) and saved > 0 else 0
        elif since is None or now.date() - since > self.MAX_GAP:
            started, window, page = now, None, 0
        else:
            started, window, page = now, (since, now.date()), 0

        seen: set[str] = set()  # new records push others onto the next page
        requests = 0
        while True:
            if window is None and requests == self.WALK_PAGES:
                ctx.cursor = {"walk": {"page": page, "started": started.isoformat()}}
                return  # on in the next run
            if requests:
                await self._sleep(self.PAUSE)
            requests += 1
            try:
                body = await self._page(ctx, page, window)
            except FeedError as exc:
                status = exc.status if isinstance(exc, FeedHTTPError) else None
                # A limit: refused, or still failing after the client's retries (429, 5xx).
                if requests == 1 or not (status in self.THROTTLED or type(exc) is FeedError):
                    raise
                log.warning("euvd.throttled", page=page, status=status, walk=window is None)
                if window is None:
                    ctx.cursor = {"walk": {"page": page, "started": started.isoformat()}}
                return  # a window is read again as a whole: the cursor stays
            items, total = body["items"], body["total"]
            for item in items:
                found = record(item)
                if isinstance(found, FeedRecord):
                    if found.source_id in seen:
                        continue
                    seen.add(found.source_id)
                if found is not None:
                    yield found
            page += 1
            if window is None:
                ctx.progress = {"walk": {"page": page, "started": started.isoformat()}}
                if requests % self.LOG_EVERY == 0:
                    log.info("euvd.walk", read=page * self.PAGE, total=total)
            if not items or page * self.PAGE >= total:
                break
        ctx.cursor = {"since": started.date().isoformat()}

    async def _page(self, ctx: FetchContext, page: int, window: tuple[date, date] | None) -> dict[str, Any]:
        params: dict[str, str | int] = {"size": self.PAGE, "page": page}
        if window is not None:
            params |= {"fromUpdatedDate": window[0].isoformat(), "toUpdatedDate": window[1].isoformat()}
        response = await ctx.client.get(f"{self.URL}?{urlencode(params)}", max_bytes=self.MAX_PAGE_BYTES)
        try:
            body = response.json()
        except ValueError as exc:
            raise FeedFormatError(f"EUVD answered no JSON: {exc}") from exc
        total = body.get("total") if isinstance(body, dict) else None
        if not isinstance(body, dict) or not isinstance(body.get("items"), list) or not isinstance(total, int):
            raise FeedFormatError("EUVD answered no page of records")
        return body


def _day(value: object) -> date | None:
    try:
        return date.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        return None

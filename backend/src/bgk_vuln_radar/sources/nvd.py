"""NVD's CVE API 2.0 (services.nvd.nist.gov): NVD's own CVSS scores and CPE configurations.

Since April 2025 NVD analyses only a part of the new CVEs (2 of 548 on
2026-10-22), but for older ones it has what many CVE records lack: scores, and
the products with their versions as CPE configurations where the record says
"n/a". Checked 2026-10-26: 414,379 records; NVD sorts them by publication; a
page of 2,000 is 11 MB (compressed in transit) and takes 25 to 35 seconds; a
two-hour window held 359 changes.

The first run walks the whole list, 2,000 records a page, about two hours. It
saves its progress with every stored batch, so a failed walk resumes where it
stopped; the window of the next run starts with the walk, which catches what
changed meanwhile. Later runs read what NVD changed since the last one
(``lastModStartDate``/``lastModEndDate``, one hour of overlap): one page
mostly. A record that changes while a window is read drops out of it and the
ones after it move up, so its pages overlap by 100 records. After a gap of
more than 30 days (the API allows windows of 120) the whole list is walked
again, which resumes after a failure, unlike a window.

Of a record the radar keeps NVD's part: its status, dates, NVD's own metrics
(``nvd@nist.gov``) and the configurations. The descriptions, references and
the CNA's data come with the CVE list: a quarter of the size remains.

NVD allows 50 requests per 30 seconds with a key (header ``apiKey``, only to
this host), 5 without; the run pauses between pages accordingly.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar
from urllib.parse import urlencode

import structlog

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.normalize.cve5 import parse_datetime
from bgk_vuln_radar.normalize.nvd import FEED, METRICS, NVD_SOURCE
from bgk_vuln_radar.sources.base import Connector, FeedFormatError, FeedRecord, FetchContext, RecordProblem

HOST = "services.nvd.nist.gov"
log = structlog.get_logger(__name__)
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_MATCH_FIELDS = (
    "vulnerable",
    "criteria",
    "versionStartIncluding",
    "versionStartExcluding",
    "versionEndIncluding",
    "versionEndExcluding",
)
MiB = 1024 * 1024


def api_time(value: datetime) -> str:
    """``2026-10-26T16:00:00.000+00:00``, as the API takes it."""
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def _nodes(nodes: object) -> list[dict[str, Any]]:
    kept: list[dict[str, Any]] = []
    for node in nodes if isinstance(nodes, list) else []:
        if not isinstance(node, dict):
            continue
        matches = [
            {key: match[key] for key in _MATCH_FIELDS if key in match}
            for match in node.get("cpeMatch") or []
            if isinstance(match, dict)
        ]
        trimmed: dict[str, Any] = {"operator": node.get("operator"), "negate": node.get("negate"), "cpeMatch": matches}
        if children := _nodes(node.get("children")):
            trimmed["children"] = children
        kept.append(trimmed)
    return kept


def trim(cve: dict[str, Any]) -> dict[str, Any]:
    """The part of an NVD record the radar uses: status, dates, NVD's metrics and the configurations."""
    metrics = cve.get("metrics")
    if not isinstance(metrics, dict):
        metrics = {}
    own = {
        key: [e for e in metrics.get(key) or [] if isinstance(e, dict) and e.get("source") == NVD_SOURCE]
        for key in METRICS
    }
    configurations = cve.get("configurations")
    listed = configurations if isinstance(configurations, list) else []
    return {
        "id": cve.get("id"),
        "vulnStatus": cve.get("vulnStatus"),
        "published": cve.get("published"),
        "lastModified": cve.get("lastModified"),
        "metrics": {key: entries for key, entries in own.items() if entries},
        "configurations": [
            {"operator": c.get("operator"), "negate": c.get("negate"), "nodes": _nodes(c.get("nodes"))}
            for c in listed
            if isinstance(c, dict)
        ],
    }


def _record(item: object) -> FeedRecord | RecordProblem:
    cve = item.get("cve") if isinstance(item, dict) else None
    cve_id = cve.get("id") if isinstance(cve, dict) else None
    if not isinstance(cve, dict) or not isinstance(cve_id, str) or not _CVE.match(cve_id):
        excerpt = json.dumps(item, ensure_ascii=False, default=str)[:500]
        return RecordProblem(str(cve_id)[:200] if cve_id else None, "record without a valid CVE ID", excerpt)
    return FeedRecord(source_id=cve_id, payload=trim(cve), modified_at=parse_datetime(cve.get("lastModified")))


class NvdCves(Connector):
    name: ClassVar[str] = FEED
    title: ClassVar[str] = "NVD"
    schedule: ClassVar[str] = "5 */2 * * *"
    interval: ClassVar[timedelta] = timedelta(hours=2)
    allowed_hosts: ClassVar[frozenset[str]] = frozenset({HOST})
    #: A window holds whatever NVD changed: hundreds, or (on a day of bulk edits) tens of thousands.
    steady_volume: ClassVar[bool] = False
    #: NVD's terms of use ask for it, prominently (https://nvd.nist.gov/developers/terms-of-use).
    notice: ClassVar[str] = "This product uses data from the NVD API but is not endorsed or certified by the NVD."

    URL: ClassVar[str] = f"https://{HOST}/rest/json/cves/2.0"
    #: The most the API returns per request.
    PAGE: ClassVar[int] = 2000
    MAX_PAGE_BYTES: ClassVar[int] = 64 * MiB
    #: Records the pages of a window overlap by (see the module's description).
    PAGE_OVERLAP: ClassVar[int] = 100
    #: Changes that NVD dates before they are visible are read again with the next window.
    OVERLAP: ClassVar[timedelta] = timedelta(hours=1)
    #: Longer gaps are read by walking the whole list, which can resume after a failure.
    MAX_WINDOW: ClassVar[timedelta] = timedelta(days=30)
    #: Seconds between requests: NVD allows 50 in 30 seconds with a key, 5 without.
    PAUSE_WITH_KEY: ClassVar[float] = 0.7
    PAUSE_WITHOUT_KEY: ClassVar[float] = 6.5
    #: A walk logs its progress every so many pages (about a quarter of an hour).
    LOG_EVERY: ClassVar[int] = 20

    def __init__(self, sleep: Callable[[float], Awaitable[None]] = asyncio.sleep) -> None:
        self._sleep = sleep

    @classmethod
    def auth_headers(cls, settings: Settings) -> dict[str, dict[str, str]]:
        if settings.nvd_api_key is None:
            return {}
        return {HOST: {"apiKey": settings.nvd_api_key.get_secret_value()}}

    async def fetch(self, ctx: FetchContext) -> AsyncIterator[FeedRecord | RecordProblem]:
        has_key = ctx.settings is not None and ctx.settings.nvd_api_key is not None
        pause = self.PAUSE_WITH_KEY if has_key else self.PAUSE_WITHOUT_KEY
        walk = ctx.cursor.get("walk")
        since = parse_datetime(ctx.cursor.get("since"))
        now = utcnow()
        if isinstance(walk, dict) and (started := parse_datetime(walk.get("started"))) is not None:
            # A walk that failed: on from where its progress was saved.
            saved = walk.get("index")
            window, index = None, saved if isinstance(saved, int) and saved > 0 else 0
        elif since is None or now - since > self.MAX_WINDOW:
            started, window, index = now, None, 0
        else:
            started, window, index = now, (since, now), 0

        seen: set[str] = set()  # a window's pages overlap
        requests = 0
        while True:
            if requests:
                await self._sleep(pause)
            requests += 1
            page = await self._page(ctx, index, window)
            items, total = page["vulnerabilities"], page["totalResults"]
            for item in items:
                record = _record(item)
                if window is not None and isinstance(record, FeedRecord):
                    if record.source_id in seen:
                        continue
                    seen.add(record.source_id)
                yield record
            done = index + len(items)
            if window is None:
                ctx.progress = {"walk": {"index": done, "started": started.isoformat()}}
                if requests % self.LOG_EVERY == 0:
                    log.info("nvd.walk", read=done, total=total)
            if done >= total:
                break
            if not items:
                raise FeedFormatError(f"NVD returned no records at {index} of {total}")
            # Pages of a window overlap: records that changed meanwhile left it, and the rest moved up.
            index = done - self.PAGE_OVERLAP if window is not None and len(items) > self.PAGE_OVERLAP else done
        ctx.cursor = {"since": (started - self.OVERLAP).isoformat()}

    async def _page(self, ctx: FetchContext, index: int, window: tuple[datetime, datetime] | None) -> dict[str, Any]:
        params = {"resultsPerPage": str(self.PAGE), "startIndex": str(index)}
        if window is not None:
            params |= {"lastModStartDate": api_time(window[0]), "lastModEndDate": api_time(window[1])}
        response = await ctx.client.get(f"{self.URL}?{urlencode(params)}", max_bytes=self.MAX_PAGE_BYTES)
        try:
            page = response.json()
        except ValueError as exc:
            raise FeedFormatError(f"NVD answered no JSON: {exc}") from exc
        if (
            not isinstance(page, dict)
            or not isinstance(page.get("vulnerabilities"), list)
            or not isinstance(page.get("totalResults"), int)
            or isinstance(page.get("totalResults"), bool)
        ):
            raise FeedFormatError("NVD answered no list of CVEs")
        return page

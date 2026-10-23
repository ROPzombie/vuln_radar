"""CISA Known Exploited Vulnerabilities catalog.

One JSON document with every KEV entry. Fetched hourly with a conditional
request; CISA answers 304 until the catalog changes (typically a few times a
week). Each entry becomes one record, keyed by CVE ID.
"""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar

from bgk_vuln_radar.sources.base import Connector, FeedFormatError, FeedRecord, FetchContext, RecordProblem

CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")


def _date(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=UTC)
    except ValueError:
        return None


class CisaKev(Connector):
    name: ClassVar[str] = "cisa_kev"
    title: ClassVar[str] = "CISA Known Exploited Vulnerabilities"
    schedule: ClassVar[str] = "7 * * * *"
    interval: ClassVar[timedelta] = timedelta(hours=1)
    allowed_hosts: ClassVar[frozenset[str]] = frozenset({"www.cisa.gov"})
    max_runtime: ClassVar[timedelta] = timedelta(minutes=15)

    URL: ClassVar[str] = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    #: The catalog is about 1.5 MB; anything near this limit is not the catalog.
    MAX_BYTES: ClassVar[int] = 50 * 1024 * 1024
    #: Entries are removed only rarely. A catalog that shrinks by more than
    #: this share is treated as damaged rather than stored.
    MAX_SHRINK: ClassVar[float] = 0.10

    async def fetch(self, ctx: FetchContext) -> AsyncIterator[FeedRecord | RecordProblem]:
        response = await ctx.client.get(
            self.URL, max_bytes=self.MAX_BYTES, etag=ctx.etag, last_modified=ctx.last_modified
        )
        if response.not_modified:
            ctx.mark_not_modified()
            return
        try:
            doc = response.json()
        except ValueError as exc:
            raise FeedFormatError(f"KEV catalog is not JSON: {exc}") from exc
        entries = doc.get("vulnerabilities") if isinstance(doc, dict) else None
        if not isinstance(entries, list):
            raise FeedFormatError("KEV catalog has no 'vulnerabilities' list")

        previous = ctx.cursor.get("count")
        if isinstance(previous, int) and len(entries) < previous * (1 - self.MAX_SHRINK):
            raise FeedFormatError(f"KEV catalog shrank from {previous} to {len(entries)} entries")

        ctx.etag = response.etag
        ctx.last_modified = response.last_modified
        ctx.cursor = {"count": len(entries), "catalogVersion": doc.get("catalogVersion")}

        for entry in entries:
            cve = entry.get("cveID") if isinstance(entry, dict) else None
            cve = cve.strip().upper() if isinstance(cve, str) else None
            if not cve or not CVE_ID.match(cve):
                yield RecordProblem(cve, "entry without a valid cveID", _excerpt(entry))
                continue
            yield FeedRecord(source_id=cve, payload=entry, modified_at=_date(entry.get("dateAdded")))


def _excerpt(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False)[:500]
    except TypeError, ValueError:
        return repr(value)[:500]

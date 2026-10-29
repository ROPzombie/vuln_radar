"""FIRST EPSS: the probability that a CVE is exploited within the next 30 days.

One gzip CSV with a score for every published CVE (about 395,000 rows), new
once a day. The ``-current`` address redirects to the dated file; its first
line names the score date, which serves as the cursor. Each CVE becomes one
record; only those whose score or percentile changed are rewritten.
"""

from __future__ import annotations

import csv
import math
import re
import zlib
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import ClassVar

from bgk_vuln_radar.sources.base import Connector, FeedFormatError, FeedRecord, FetchContext, RecordProblem

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
MiB = 1024 * 1024


def gunzip(data: bytes, limit: int) -> bytes:
    """Decompress a gzip body, refusing more than ``limit`` bytes of output."""
    decompressor = zlib.decompressobj(wbits=31)
    try:
        out = decompressor.decompress(data, limit + 1)
    except zlib.error as exc:
        raise FeedFormatError(f"not gzip data: {exc}") from exc
    if len(out) > limit or decompressor.unconsumed_tail:
        raise FeedFormatError(f"more than {limit} bytes after decompression")
    if not decompressor.eof:
        raise FeedFormatError("the gzip data is truncated")
    return out


def parse_header(line: str) -> dict[str, str]:
    """``#model_version:v2026.06.15,score_date:2026-10-24T12:03:08Z`` → its fields."""
    fields = {}
    for part in line.lstrip("#").strip().split(","):
        name, _, value = part.partition(":")
        if value:
            fields[name.strip()] = value.strip()
    return fields


class Epss(Connector):
    name: ClassVar[str] = "epss"
    title: ClassVar[str] = "FIRST EPSS"
    #: A new file appears once a day; checking four times keeps the lag small.
    schedule: ClassVar[str] = "20 */6 * * *"
    interval: ClassVar[timedelta] = timedelta(hours=6)
    allowed_hosts: ClassVar[frozenset[str]] = frozenset({"epss.empiricalsecurity.com"})

    URL: ClassVar[str] = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
    MAX_BYTES: ClassVar[int] = 50 * MiB
    MAX_CSV_BYTES: ClassVar[int] = 300 * MiB
    #: A file with this much fewer rows than the last one is treated as damaged.
    MAX_SHRINK: ClassVar[float] = 0.10

    async def fetch(self, ctx: FetchContext) -> AsyncIterator[FeedRecord | RecordProblem]:
        response = await ctx.client.get(
            self.URL, max_bytes=self.MAX_BYTES, etag=ctx.etag, last_modified=ctx.last_modified, accept="*/*"
        )
        if response.not_modified:
            ctx.mark_not_modified()
            return
        try:
            text = gunzip(response.content, self.MAX_CSV_BYTES).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FeedFormatError(f"the EPSS file is not UTF-8: {exc}") from exc
        lines = text.splitlines()
        header = parse_header(lines[0]) if lines and lines[0].startswith("#") else {}
        try:
            scored_at = datetime.fromisoformat(header["score_date"].replace("Z", "+00:00"))
        except (KeyError, ValueError) as exc:
            raise FeedFormatError(f"the EPSS file names no score date: {lines[:1]!r}") from exc
        if scored_at.tzinfo is None:
            scored_at = scored_at.replace(tzinfo=UTC)
        if ctx.cursor.get("score_date") == header["score_date"]:
            ctx.etag, ctx.last_modified = response.etag, response.last_modified
            ctx.mark_not_modified()
            return

        rows = list(csv.reader(lines[1:]))
        if not rows or [c.strip().lower() for c in rows[0]] != ["cve", "epss", "percentile"]:
            raise FeedFormatError(f"unexpected EPSS columns: {rows[:1]!r}")
        rows = rows[1:]
        previous = ctx.cursor.get("count")
        if isinstance(previous, int) and len(rows) < previous * (1 - self.MAX_SHRINK):
            raise FeedFormatError(f"the EPSS file shrank from {previous} to {len(rows)} rows")

        ctx.etag, ctx.last_modified = response.etag, response.last_modified
        ctx.cursor = {
            "score_date": header["score_date"],
            "model_version": header.get("model_version"),
            "count": len(rows),
        }
        for row in rows:
            if len(row) != 3 or not _CVE_ID.match(row[0].strip()):
                yield RecordProblem(row[0][:40] if row else None, "not a CVE row", ",".join(row)[:200])
                continue
            try:
                score, percentile = float(row[1]), float(row[2])
            except ValueError:
                yield RecordProblem(row[0], "EPSS values are not numbers", ",".join(row)[:200])
                continue
            if not all(math.isfinite(v) and 0 <= v <= 1 for v in (score, percentile)):
                yield RecordProblem(row[0], "EPSS values out of range", ",".join(row)[:200])
                continue
            yield FeedRecord(row[0].strip(), {"epss": score, "percentile": percentile}, modified_at=scored_at)

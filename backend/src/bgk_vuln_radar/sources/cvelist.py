"""CVE List V5 (github.com/CVEProject/cvelistV5): every CVE record, kept current hourly.

The CVE Program publishes a GitHub release every hour. Each carries a delta ZIP
with every record changed since 00:00 UTC of that day (it grows through the
day) and the baseline of all records at midnight (about 640 MB, a ZIP inside a
ZIP). After the last hour, an ``at_end_of_day`` release holds the whole day.

A run takes, for each day since the cursor, that day's latest delta (the
end-of-day one for finished days); records that are stored unchanged cost
nothing, so the growing delta can be taken every hour. Without a cursor, after
a gap of more than three days, or if a finished day has no end-of-day delta,
the run loads the baseline of the newest day instead, then that day's delta:
the first run loads everything.
"""

from __future__ import annotations

import asyncio
import json
import re
import uuid
import zipfile
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path
from typing import Any, ClassVar

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.normalize.cve5 import parse_datetime
from bgk_vuln_radar.sources.base import Connector, FeedFormatError, FeedRecord, FetchContext, RecordProblem
from bgk_vuln_radar.sources.zips import Limits, Member, extract_single, iter_members, remove_quietly

_TAG = re.compile(r"^cve_(\d{4}-\d{2}-\d{2})_(?:(\d{2})00Z|at_end_of_day)$")
_ASSET_PREFIX = "https://github.com/CVEProject/cvelistV5/releases/download/"
_RECORD_NAME = re.compile(r"(?:^|/)(CVE-\d{4}-\d{4,})\.json$")
_INNER_ZIP = re.compile(r"\.zip$")
#: Files of this connector in the staging directory start with this.
_STAGING_PREFIX = "cvelist-"
_END_OF_DAY = 24
MiB = 1024 * 1024


@dataclass(frozen=True, slots=True)
class Release:
    tag: str
    day: date
    #: 0 to 23 for the hourly releases, 24 for the end-of-day one.
    hour: int
    delta_url: str
    baseline_url: str | None


def parse_releases(doc: object) -> list[Release]:
    """The CVE releases of a GitHub release list, oldest first.

    Raises:
        FeedFormatError: Not a release list, or none of the expected releases.
    """
    if not isinstance(doc, list):
        raise FeedFormatError("the release list is not a JSON array")
    releases = []
    for entry in doc:
        tag = entry.get("tag_name") if isinstance(entry, dict) else None
        match = _TAG.match(tag) if isinstance(tag, str) else None
        if match is None or entry.get("draft") or entry.get("prerelease"):
            continue
        assets = {
            str(a.get("name")): str(a.get("browser_download_url"))
            for a in entry.get("assets") or []
            if isinstance(a, dict) and str(a.get("browser_download_url", "")).startswith(_ASSET_PREFIX)
        }
        delta = next((url for name, url in assets.items() if "_delta_CVEs_" in name and name.endswith(".zip")), None)
        if delta is None:
            continue
        baseline = next((url for name, url in assets.items() if "_all_CVEs_at_midnight" in name), None)
        try:
            day = date.fromisoformat(match.group(1))
        except ValueError:
            continue
        hour = int(match.group(2)) if match.group(2) else _END_OF_DAY
        releases.append(Release(str(tag), day, hour, delta, baseline))
    if not releases:
        raise FeedFormatError("the release list holds no CVE releases")
    return sorted(releases, key=lambda r: (r.day, r.hour))


def plan(
    releases: list[Release], cursor: dict[str, Any], *, baseline_after: int
) -> tuple[Release | None, list[Release]]:
    """What to load: a release whose baseline comes first (or None), then deltas, in order."""
    latest = releases[-1]
    by_day: dict[date, list[Release]] = {}
    for release in releases:
        by_day.setdefault(release.day, []).append(release)
    try:
        cursor_day = date.fromisoformat(str(cursor.get("day")))
    except ValueError:
        cursor_day = None
    if cursor_day is None or cursor_day < releases[0].day or (latest.day - cursor_day).days > baseline_after:
        return latest, [latest]

    deltas = []
    day = cursor_day
    while day < latest.day:
        end_of_day = [r for r in by_day.get(day, []) if r.hour == _END_OF_DAY]
        if not end_of_day:
            return latest, [latest]
        if end_of_day[0].tag != cursor.get("release"):
            deltas.append(end_of_day[0])
        day += timedelta(days=1)
    deltas.append(latest)
    return None, deltas


def _record(member: Member) -> FeedRecord | RecordProblem:
    match = _RECORD_NAME.search(member.name)
    expected = match.group(1) if match else None
    if member.data is None:
        return RecordProblem(expected, member.problem or "unreadable member", member.name)
    try:
        payload = json.loads(member.data)
    except ValueError as exc:
        return RecordProblem(expected, f"not JSON: {exc}", member.data[:200].decode("utf-8", "replace"))
    meta = payload.get("cveMetadata") if isinstance(payload, dict) else None
    cve_id = meta.get("cveId") if isinstance(meta, dict) else None
    if not isinstance(meta, dict) or cve_id != expected:
        return RecordProblem(expected, f"cveId {cve_id!r} does not match the file name {member.name}")
    return FeedRecord(source_id=str(expected), payload=payload, modified_at=parse_datetime(meta.get("dateUpdated")))


def _next_chunk(members: Iterator[Member], size: int) -> list[FeedRecord | RecordProblem]:
    chunk: list[FeedRecord | RecordProblem] = []
    for member in members:
        chunk.append(_record(member))
        if len(chunk) >= size:
            break
    return chunk


class CveListV5(Connector):
    name: ClassVar[str] = "cvelist"
    title: ClassVar[str] = "CVE List V5"
    #: Releases appear 25 to 40 minutes past the hour.
    schedule: ClassVar[str] = "50 * * * *"
    interval: ClassVar[timedelta] = timedelta(hours=1)
    allowed_hosts: ClassVar[frozenset[str]] = frozenset(
        {"api.github.com", "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}
    )
    #: The baseline (1.4 GB with its unpacked inner archive) is downloaded and
    #: unpacked before the first batch is stored.
    lease: ClassVar[timedelta] = timedelta(minutes=30)
    #: The daily delta starts empty at midnight and grows: no steady count to compare with.
    steady_volume: ClassVar[bool] = False

    RELEASES_URL: ClassVar[str] = "https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=100"
    MAX_RELEASES_BYTES: ClassVar[int] = 20 * MiB
    MAX_DELTA_BYTES: ClassVar[int] = 1024 * MiB
    MAX_BASELINE_BYTES: ClassVar[int] = 2048 * MiB
    MAX_INNER_BYTES: ClassVar[int] = 3072 * MiB
    LIMITS: ClassVar[Limits] = Limits(max_member_bytes=4 * MiB, max_total_bytes=12_288 * MiB, max_members=1_000_000)
    #: Longer gaps are filled from the baseline rather than from daily deltas.
    BASELINE_AFTER_DAYS: ClassVar[int] = 3
    #: Members read per hop to the worker thread.
    CHUNK: ClassVar[int] = 500

    @classmethod
    def auth_headers(cls, settings: Settings) -> dict[str, dict[str, str]]:
        if settings.github_token is None:
            return {}
        return {"api.github.com": {"Authorization": f"Bearer {settings.github_token.get_secret_value()}"}}

    async def fetch(self, ctx: FetchContext) -> AsyncIterator[FeedRecord | RecordProblem]:
        # Files of a run that crashed; only one run of this source exists at a time.
        await asyncio.to_thread(remove_quietly, *ctx.staging_dir.glob(f"{_STAGING_PREFIX}*"))
        response = await ctx.client.get(
            self.RELEASES_URL, max_bytes=self.MAX_RELEASES_BYTES, etag=ctx.etag, accept="application/vnd.github+json"
        )
        if response.not_modified:
            ctx.mark_not_modified()
            return
        try:
            releases = parse_releases(response.json())
        except ValueError as exc:
            raise FeedFormatError(f"the release list is not JSON: {exc}") from exc
        latest = releases[-1]
        if ctx.cursor.get("release") == latest.tag:
            ctx.etag = response.etag
            ctx.mark_not_modified()
            return

        baseline, deltas = plan(releases, ctx.cursor, baseline_after=self.BASELINE_AFTER_DAYS)
        if baseline is not None:
            if baseline.baseline_url is None:
                raise FeedFormatError(f"release {baseline.tag} has no midnight baseline")
            async for item in self._baseline(ctx, baseline.baseline_url):
                yield item
        for release in deltas:
            async for item in self._archive(ctx, release.delta_url, self.MAX_DELTA_BYTES):
                yield item
        ctx.etag = response.etag
        ctx.cursor = {"release": latest.tag, "day": latest.day.isoformat()}

    async def _baseline(self, ctx: FetchContext, url: str) -> AsyncIterator[FeedRecord | RecordProblem]:
        download = await ctx.client.download(
            url, ctx.staging_dir, max_bytes=self.MAX_BASELINE_BYTES, prefix=_STAGING_PREFIX, suffix=".zip"
        )
        inner = ctx.staging_dir / f"{_STAGING_PREFIX}{uuid.uuid4().hex}-inner.zip"
        try:
            await asyncio.to_thread(extract_single, download.path, _INNER_ZIP, inner, max_bytes=self.MAX_INNER_BYTES)
            await asyncio.to_thread(remove_quietly, download.path)
            async for item in self._records(inner):
                yield item
        finally:
            await asyncio.to_thread(remove_quietly, download.path, inner)

    async def _archive(self, ctx: FetchContext, url: str, max_bytes: int) -> AsyncIterator[FeedRecord | RecordProblem]:
        download = await ctx.client.download(
            url, ctx.staging_dir, max_bytes=max_bytes, prefix=_STAGING_PREFIX, suffix=".zip"
        )
        try:
            async for item in self._records(download.path):
                yield item
        finally:
            await asyncio.to_thread(remove_quietly, download.path)

    async def _records(self, path: Path) -> AsyncIterator[FeedRecord | RecordProblem]:
        """The records of a ZIP on disk, parsed in a worker thread a chunk at a time."""
        try:
            archive = await asyncio.to_thread(zipfile.ZipFile, path)
        except zipfile.BadZipFile as exc:
            raise FeedFormatError(f"{path.name} is not a valid ZIP archive: {exc}") from exc
        try:
            members = iter_members(archive, _RECORD_NAME, self.LIMITS)
            while chunk := await asyncio.to_thread(_next_chunk, members, self.CHUNK):
                for item in chunk:
                    yield item
        finally:
            archive.close()

"""Nuclei templates: ProjectDiscovery's public checks that exploit a CVE.

``cves.json`` in projectdiscovery/nuclei-templates (MIT) lists the template of
each CVE, one JSON object a line: the CVE, the template's name and severity, and
its file. Checked 2026-10-27: 4,534 CVEs, 2.2 MB; fetched hourly with the ETag
GitHub's raw host sends. A template counts as a public exploit (P2), as a
Metasploit module or an Exploit-DB entry does (decided 2026-10-27): curated,
unlike the GitHub links Exploit-Index collects, whose "Verified" ones are mostly
data mirrors such as NVD's JSON feeds. Exploit-Index is not used.
"""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator
from datetime import timedelta
from typing import ClassVar

from bgk_vuln_radar.sources.base import Connector, FeedFormatError, FeedRecord, FetchContext, RecordProblem

FEED = "nuclei"
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


class NucleiTemplates(Connector):
    name: ClassVar[str] = FEED
    title: ClassVar[str] = "Nuclei templates"
    schedule: ClassVar[str] = "50 * * * *"
    interval: ClassVar[timedelta] = timedelta(hours=1)
    allowed_hosts: ClassVar[frozenset[str]] = frozenset({"raw.githubusercontent.com"})

    URL: ClassVar[str] = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
    #: The list is about 2 MB; anything near this limit is not it.
    MAX_BYTES: ClassVar[int] = 32 * 1024 * 1024
    #: Templates are removed only rarely; far fewer hint at a damaged file.
    MAX_SHRINK: ClassVar[float] = 0.10

    async def fetch(self, ctx: FetchContext) -> AsyncIterator[FeedRecord | RecordProblem]:
        response = await ctx.client.get(
            self.URL, max_bytes=self.MAX_BYTES, etag=ctx.etag, last_modified=ctx.last_modified
        )
        if response.not_modified:
            ctx.mark_not_modified()
            return
        records: dict[str, FeedRecord] = {}
        problems: list[RecordProblem] = []
        for number, line in enumerate(response.content.decode("utf-8", errors="replace").splitlines(), start=1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except ValueError:
                problems.append(RecordProblem(f"line {number}", "not JSON", line[:500]))
                continue
            cve = item.get("ID") if isinstance(item, dict) else None
            if not isinstance(cve, str) or not _CVE.match(cve.strip()):
                problems.append(RecordProblem(f"line {number}", "a template without a CVE", line[:500]))
                continue
            info = item.get("Info") if isinstance(item.get("Info"), dict) else {}
            payload = {
                "name": str(info.get("Name") or "").strip()[:500],
                "severity": str(info.get("Severity") or "").strip().lower()[:16],
                "path": str(item.get("file_path") or "").strip()[:300],
            }
            records[cve.strip().upper()] = FeedRecord(source_id=cve.strip().upper(), payload=payload)
        if not records:
            raise FeedFormatError("the Nuclei template list names no CVE")
        previous = ctx.cursor.get("templates")
        if isinstance(previous, int) and len(records) < previous * (1 - self.MAX_SHRINK):
            raise FeedFormatError(f"Nuclei templates of CVEs shrank from {previous} to {len(records)}")
        ctx.etag = response.etag
        ctx.last_modified = response.last_modified
        ctx.cursor = {"templates": len(records)}
        for problem in problems:
            yield problem
        for record in records.values():
            yield record

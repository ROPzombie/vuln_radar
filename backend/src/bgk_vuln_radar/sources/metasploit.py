"""Metasploit's module metadata: which modules exploit, scan for or use which CVEs.

``db/modules_metadata_base.json`` in rapid7/metasploit-framework (BSD-3-Clause)
lists every module with its references; an automatic commit updates it almost
daily. Checked 2026-10-26: 7,218 modules, 3,127 of them name 3,198 CVEs, 1,542
of those can check a target without exploiting it. Fetched hourly with the ETag
GitHub's raw host sends; when the file changed (11 MB), each module that names a
CVE becomes one record, keyed by its full name. The file is public: no token.

A module removed from the framework stays stored (rare, and it was public).
"""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator
from datetime import datetime, timedelta
from typing import Any, ClassVar

from bgk_vuln_radar.sources.base import Connector, FeedFormatError, FeedRecord, FetchContext, RecordProblem

FEED = "metasploit"
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
#: ``exploit/windows/smb/ms17_010_eternalblue``.
_FULLNAME = re.compile(r"^[a-z]+/[A-Za-z0-9_./-]{1,290}$")
#: What a record keeps of a module; descriptions, authors and targets are left out.
FIELDS = ("name", "fullname", "type", "rank", "check", "disclosure_date", "mod_time", "path")


def _time(value: object) -> datetime | None:
    """``2025-06-06 12:39:33 +0000``."""
    if not isinstance(value, str):
        return None
    try:
        return datetime.strptime(value.strip(), "%Y-%m-%d %H:%M:%S %z")
    except ValueError:
        return None


def _excerpt(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False)[:500]
    except TypeError, ValueError:
        return repr(value)[:500]


class MetasploitModules(Connector):
    name: ClassVar[str] = FEED
    title: ClassVar[str] = "Metasploit modules"
    schedule: ClassVar[str] = "35 * * * *"
    interval: ClassVar[timedelta] = timedelta(hours=1)
    allowed_hosts: ClassVar[frozenset[str]] = frozenset({"raw.githubusercontent.com"})

    URL: ClassVar[str] = (
        "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
    )
    #: The file is about 11 MB; anything near this limit is not the module list.
    MAX_BYTES: ClassVar[int] = 64 * 1024 * 1024
    #: Modules are removed only rarely; far fewer that name a CVE hint at a damaged file.
    MAX_SHRINK: ClassVar[float] = 0.10

    async def fetch(self, ctx: FetchContext) -> AsyncIterator[FeedRecord | RecordProblem]:
        response = await ctx.client.get(
            self.URL, max_bytes=self.MAX_BYTES, etag=ctx.etag, last_modified=ctx.last_modified
        )
        if response.not_modified:
            ctx.mark_not_modified()
            return
        try:
            modules = response.json()
        except ValueError as exc:
            raise FeedFormatError(f"Metasploit module list is not JSON: {exc}") from exc
        if not isinstance(modules, dict) or not modules:
            raise FeedFormatError("Metasploit module list is not an object of modules")

        records: list[FeedRecord] = []
        problems: list[RecordProblem] = []
        for key, module in modules.items():
            if not isinstance(module, dict):
                problems.append(RecordProblem(str(key)[:300], "module is not an object", _excerpt(module)))
                continue
            references = module.get("references") or []
            cves = sorted(
                {ref.strip().upper() for ref in references if isinstance(ref, str) and _CVE.match(ref.strip())}
            )
            if not cves:
                continue  # most modules name no CVE: payloads, encoders, generic scanners
            fullname = module.get("fullname")
            if not isinstance(fullname, str) or not _FULLNAME.match(fullname):
                problems.append(RecordProblem(str(key)[:300], "module without a valid full name", _excerpt(module)))
                continue
            payload = {field: module.get(field) for field in FIELDS} | {"cves": cves}
            records.append(FeedRecord(source_id=fullname, payload=payload, modified_at=_time(module.get("mod_time"))))

        previous = ctx.cursor.get("modules")
        if isinstance(previous, int) and len(records) < previous * (1 - self.MAX_SHRINK):
            raise FeedFormatError(f"Metasploit modules that name a CVE shrank from {previous} to {len(records)}")
        ctx.etag = response.etag
        ctx.last_modified = response.last_modified
        ctx.cursor = {"modules": len(records)}
        for problem in problems:
            yield problem
        for record in records:
            yield record

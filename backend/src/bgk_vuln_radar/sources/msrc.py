"""Microsoft's Security Update Guide (MSRC's CVRF API v3.0): each month's fixed builds and KB articles.

``/cvrf/v3.0/updates`` lists the monthly documents (193 on 2026-10-27, from
2016) with when Microsoft last revised each; a document (``/cvrf/v3.0/cvrf/
2026-Oct``, 29 MB of JSON for October 2026) names per CVE the products and
their fixes: the build that fixes it, and the KB article.

Microsoft's own CVE records name the same builds for Windows, .NET, SQL Server
and Office, without the KB; and nothing for Edge where a CVE is Chromium's:
Chrome's records name Chrome only, while MSRC names "Microsoft Edge
(Chromium-based)" with Edge's own build (705 CVEs in October 2026; 154.0.4258.53
where Chrome's fix is 154.0.8037.92). So the radar keeps of each CVE Edge's fix,
and each Windows release's with its KB, which the reports name ("update to
10.0.26100.9711 (KB5127648)"). Microsoft 365 Apps get a link here too, not a
build; Azure Linux's packages and the rest are left to the CVE records.

Each CVE of Microsoft's own carries an exploit status too ("Publicly
Disclosed:No;Exploited:Yes;Latest Software Release:Exploitation Detected";
1,477 of October 2026's 3,327 CVEs, Chromium's have none). Microsoft's word
that a CVE is exploited is often the first on a Patch Tuesday, so the radar
keeps it (``msrc_status``) and takes it like KEV: P1 (decided 2026-10-29).

Each run reads the list and the documents of the last 12 months that Microsoft
revised since (it revises recent months for weeks); the first load reads all
12, one after the other, about 300 MB. A document is parsed whole (about 200 MB
of memory for October's).
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from datetime import timedelta
from typing import Any, ClassVar

from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.normalize.cve5 import parse_datetime
from bgk_vuln_radar.sources.base import Connector, FeedFormatError, FeedRecord, FetchContext, RecordProblem

FEED = "msrc"
HOST = "api.msrc.microsoft.com"
EDGE = "Microsoft Edge (Chromium-based)"
_MONTH = re.compile(r"^\d{4}-[A-Z][a-z]{2}$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
#: Microsoft's advisories ("ADV260001 Hardening changes for ReFS volumes on removable media"): notes on
#: hardening changes, by nature without a CVE; not a problem of the document.
_ADVISORY = re.compile(r"^ADV\d{6}\b")
_BUILD = re.compile(r"^\d+(?:\.\d+){1,4}$")
#: MSRC names a release per processor ("... for x64-based Systems"); the CVE records and the radar do not.
_PROCESSOR = re.compile(r"\s+for\s+(?:x64|ARM64|32-bit|x86|Itanium)(?:-based)?\s+Systems\b", re.IGNORECASE)
#: Remediation type of a vendor's fix.
_VENDOR_FIX = 2
#: Threat type of the exploit status ("Publicly Disclosed:No;Exploited:Yes;Latest Software Release:...").
_EXPLOIT_STATUS = 1
_LATEST = "latest software release:"


def product_name(name: str) -> str | None:
    """The product as the radar looks it up: Edge, or a Windows release without its processor; None for others."""
    name = _PROCESSOR.sub("", " ".join(name.split()))
    return name if name == EDGE or name.startswith("Windows ") else None


def _products(tree: object) -> dict[str, str]:
    """Product IDs and names of a document's product tree, of the products the radar keeps."""
    found: dict[str, str] = {}

    def walk(branches: object) -> None:
        for branch in branches if isinstance(branches, list) else []:
            if not isinstance(branch, dict):
                continue
            for item in branch.get("Items") or []:
                if isinstance(item, dict) and item.get("ProductID") and (name := product_name(str(item.get("Value")))):
                    found[str(item["ProductID"])] = name
            walk(branch.get("Items"))

    walk(tree.get("Branch") if isinstance(tree, dict) else None)
    for full in (tree.get("FullProductName") if isinstance(tree, dict) else None) or []:
        if isinstance(full, dict) and full.get("ProductID") and (name := product_name(str(full.get("Value")))):
            found.setdefault(str(full["ProductID"]), name)
    return found


def exploit_status(vulnerability: dict[str, Any]) -> dict[str, Any] | None:
    """Microsoft's exploit status of a CVE: whether it is exploited and publicly disclosed, and how likely
    exploitation is ("Exploitation Detected", "Exploitation More Likely", ...); None where the document has none."""
    found: dict[str, Any] = {}
    for threat in vulnerability.get("Threats") or []:
        if not isinstance(threat, dict) or threat.get("Type") != _EXPLOIT_STATUS:
            continue
        text = str((threat.get("Description") or {}).get("Value") or "")
        for part in text.split(";"):
            key, _, value = part.strip().partition(":")
            key, value = key.strip().lower(), value.strip()
            if key == "exploited" and value:
                found["exploited"] = found.get("exploited", False) or value.lower() == "yes"
            elif key == "publicly disclosed" and value:
                found["publicly_disclosed"] = found.get("publicly_disclosed", False) or value.lower() == "yes"
            elif key == _LATEST[:-1] and value and value.upper() != "N/A":
                found.setdefault("exploitability", value[:40])
    return found if "exploited" in found else None


def records(document: object, month: str) -> Iterator[FeedRecord | RecordProblem]:
    """Per CVE of a month's document, the fixes of the products the radar keeps, and its exploit status (see
    above); a CVE with neither is no record."""
    if not isinstance(document, dict) or not isinstance(document.get("Vulnerability"), list):
        raise FeedFormatError(f"MSRC's {month} is no CVRF document")
    products = _products(document.get("ProductTree"))
    released = parse_datetime((document.get("DocumentTracking") or {}).get("CurrentReleaseDate"))
    for vulnerability in document["Vulnerability"]:
        cve = str(vulnerability.get("CVE") or "").strip().upper() if isinstance(vulnerability, dict) else ""
        if not _CVE.match(cve):
            title = (
                str((vulnerability.get("Title") or {}).get("Value") or "") if isinstance(vulnerability, dict) else ""
            )
            if not _ADVISORY.match(title.strip()):
                yield RecordProblem(None, f"{month}: a vulnerability without a CVE", str(vulnerability)[:300])
            continue
        fixes: dict[str, tuple[str, str]] = {}  # product → (build, KB)
        remediations = [r for r in vulnerability.get("Remediations") or [] if isinstance(r, dict)]
        # One fix a product: the monthly update before a hotpatch, whose build a machine shows.
        remediations.sort(key=lambda r: r.get("SubType") != "Security Update")
        for remediation in remediations:
            build = str(remediation.get("FixedBuild") or "").strip()
            if remediation.get("Type") != _VENDOR_FIX or not _BUILD.match(build):
                continue
            number = str((remediation.get("Description") or {}).get("Value") or "").strip()
            kb = f"KB{number}" if number.isdigit() else ""
            for product_id in remediation.get("ProductID") or []:
                if (name := products.get(str(product_id))) is not None:
                    fixes.setdefault(name, (build, kb))
        status = exploit_status(vulnerability)
        if fixes or status:
            payload = {
                "month": month,
                "products": [{"name": name, "fixed": build, "kb": kb} for name, (build, kb) in sorted(fixes.items())],
                **({"status": status} if status else {}),
            }
            yield FeedRecord(source_id=cve, payload=payload, modified_at=released)


class MsrcUpdates(Connector):
    name: ClassVar[str] = FEED
    title: ClassVar[str] = "Microsoft Security Update Guide (MSRC)"
    schedule: ClassVar[str] = "45 */6 * * *"
    interval: ClassVar[timedelta] = timedelta(hours=6)
    allowed_hosts: ClassVar[frozenset[str]] = frozenset({HOST})
    #: The first load reads 12 months; later runs the months Microsoft revised since.
    steady_volume: ClassVar[bool] = False

    BASE: ClassVar[str] = f"https://{HOST}/cvrf/v3.0"
    MAX_LIST_BYTES: ClassVar[int] = 4 * 1024 * 1024
    #: October 2026's document is 29 MB; anything near this is not one.
    MAX_DOCUMENT_BYTES: ClassVar[int] = 160 * 1024 * 1024
    #: The months read: Edge's and Windows' fixes of older ones are left to Rapid7.
    MONTHS: ClassVar[timedelta] = timedelta(days=366)
    #: What a record holds; raised when the connector reads more from a document (2: the exploit status). The
    #: first run after a raise reads the months of the window once more, revised or not.
    FORMAT: ClassVar[int] = 2
    PAUSE: ClassVar[float] = 1.0

    def __init__(self, sleep: Callable[[float], Awaitable[None]] = asyncio.sleep) -> None:
        self._sleep = sleep

    async def fetch(self, ctx: FetchContext) -> AsyncIterator[FeedRecord | RecordProblem]:
        response = await ctx.client.get(f"{self.BASE}/updates", max_bytes=self.MAX_LIST_BYTES)
        try:
            body = response.json()
        except ValueError as exc:
            raise FeedFormatError(f"MSRC's list is no JSON: {exc}") from exc
        listed = body.get("value") if isinstance(body, dict) else None
        if not isinstance(listed, list) or not listed:
            raise FeedFormatError("MSRC lists no monthly document")
        read: dict[str, Any] = dict(ctx.cursor.get("months") or {}) if ctx.cursor.get("format") == self.FORMAT else {}
        oldest = utcnow() - self.MONTHS
        window, due = set(), []
        for entry in listed:
            month = str(entry.get("ID") or "") if isinstance(entry, dict) else ""
            released = parse_datetime(entry.get("InitialReleaseDate")) if isinstance(entry, dict) else None
            revised = str(entry.get("CurrentReleaseDate") or "") if isinstance(entry, dict) else ""
            if not _MONTH.match(month) or released is None or released < oldest:
                continue
            window.add(month)
            if read.get(month) != revised:
                due.append((released, month, revised))
        if not due:
            ctx.mark_not_modified()
            return
        for count, (_, month, revised) in enumerate(sorted(due, reverse=True)):  # the newest first
            if count:
                await self._sleep(self.PAUSE)
            document = await ctx.client.get(f"{self.BASE}/cvrf/{month}", max_bytes=self.MAX_DOCUMENT_BYTES)
            try:
                content = document.json()
            except ValueError as exc:
                raise FeedFormatError(f"MSRC's {month} is no JSON: {exc}") from exc
            for found in records(content, month):
                yield found
            del content
            read[month] = revised
            ctx.progress = {"months": dict(read), "format": self.FORMAT}
        # Months that left the window are forgotten.
        ctx.cursor = {"months": {m: r for m, r in read.items() if m in window}, "format": self.FORMAT}

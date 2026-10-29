"""BSI CERT-Bund's Warn- und Informationsdienst (WID): advisories in German, as CSAF 2.0, with fixed versions.

BSI is a CSAF trusted provider (``/.well-known/csaf/provider-metadata.json`` on
``wid.cert-bund.de``). Its public (TLP WHITE) directory lists each document with
its last change in ``changes.csv``, newest first (checked 2026-10-27: 0.8 MB for
14,337 WID advisories since 2022 and 8 of BSI's own coordinated disclosures,
about 90 changes a day); the radar reads it instead of the 48 MB ROLIE feed.

An advisory names products by vendor and product, about half of them with
versions: "Securepoint UTM <14.1.9.2", or "Dell Secure Connect Gateway
<5.36.00.16" for 432 Linux kernel CVEs, as the appliance carries the kernel. It
states only "known affected", no fixed or not-affected lists: a range "<X" says
that X fixes it. The radar keeps of an advisory its title and summary (German),
BSI's rating, its CVEs, and the products with a version range with their CVEs;
a product without versions says nothing about a version.

The first load walks all documents, newest first, 600 a run one second apart
(about ten minutes), and goes on in the next run an hour later: about a day.
Until it is through, the feed counts as loading (``cursor["loading"]``): what it
brings is baseline, not news (``matching/engine.py``). A 403 after a run's
first document ends the run early, as a limit, and so does a 429 or 5xx the
client's retries could not get past. What changes during the
walk is read when it is through; later runs read what changed since. The
documents come over TLS from BSI's host; their OpenPGP signatures are not
checked yet.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import re
from collections import defaultdict
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import timedelta
from typing import Any, ClassVar

import structlog

from bgk_vuln_radar.normalize.cve5 import parse_datetime
from bgk_vuln_radar.sources.base import Connector, FeedFormatError, FeedRecord, FetchContext, RecordProblem
from bgk_vuln_radar.sources.http import FeedError, FeedHTTPError

FEED = "bsi_wid"
HOST = "wid.cert-bund.de"
log = structlog.get_logger(__name__)

_PATH = re.compile(r"^\d{4}/(?:wid-sec-w|bsi)-\d{4}-\d{1,6}\.json$")
_ID = re.compile(r"^(?:WID-SEC-W|BSI)-\d{4}-\d{1,6}$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
#: BSI's ratings, as the radar's evidence names them.
SEVERITIES = {"niedrig": "low", "mittel": "medium", "hoch": "high", "kritisch": "critical"}
#: Branches that name a version, not a part of the product.
_VERSIONS = frozenset({"product_version", "product_version_range"})


def changes(content: bytes) -> list[tuple[str, str]]:
    """``(changed, path)`` of each document ``changes.csv`` lists; lines not understood are left out."""
    found = []
    for row in csv.reader(io.StringIO(content.decode("utf-8", errors="replace"))):
        if len(row) == 2 and _PATH.match(row[0].strip()) and row[1].strip():
            found.append((row[1].strip(), row[0].strip()))
    return found


def _excerpt(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False)[:500]
    except TypeError, ValueError:
        return repr(value)[:500]


def _ranged(branches: object, trail: tuple[tuple[str, str], ...], found: dict[str, dict[str, str]]) -> None:
    """The products of a product tree that carry a version range, by product ID."""
    for branch in branches if isinstance(branches, list) else []:
        if not isinstance(branch, dict):
            continue
        here = (*trail, (str(branch.get("category") or ""), str(branch.get("name") or "").strip()))
        product = branch.get("product")
        if here[-1][0] == "product_version_range" and isinstance(product, dict) and product.get("product_id"):
            found[str(product["product_id"])] = {
                "vendor": next((name for category, name in here if category == "vendor"), "")[:200],
                "product": " ".join(name for category, name in trail if category not in {"vendor", *_VERSIONS})[:300],
                "range": here[-1][1][:200],
            }
        _ranged(branch.get("branches"), here, found)


def advisory(doc: object) -> FeedRecord | RecordProblem | None:
    """What the radar keeps of one advisory (see above); None for one without a CVE."""
    document = doc.get("document") if isinstance(doc, dict) else None
    tracking = document.get("tracking") if isinstance(document, dict) else None
    wid = tracking.get("id") if isinstance(tracking, dict) else None
    if not isinstance(doc, dict) or not isinstance(document, dict) or not isinstance(tracking, dict):
        return RecordProblem(None, "not a CSAF document", _excerpt(doc))
    if not isinstance(wid, str) or not _ID.match(wid):
        return RecordProblem(None, "an advisory without a valid ID", _excerpt(tracking))
    products: dict[str, dict[str, str]] = {}
    _ranged((doc.get("product_tree") or {}).get("branches"), (), products)
    cves: set[str] = set()
    affected: dict[str, set[str]] = defaultdict(set)  # product ID → CVEs
    for vulnerability in doc.get("vulnerabilities") or []:
        cve = str(vulnerability.get("cve") or "").strip().upper() if isinstance(vulnerability, dict) else ""
        if not _CVE.match(cve):
            continue
        cves.add(cve)
        for product_id in (vulnerability.get("product_status") or {}).get("known_affected") or []:
            if str(product_id) in products:
                affected[str(product_id)].add(cve)
    if not cves:
        return None  # the radar's data is about CVEs
    notes = [note for note in document.get("notes") or [] if isinstance(note, dict)]
    summary = next((str(note.get("text") or "") for note in notes if note.get("category") == "summary"), "")
    severity = str((document.get("aggregate_severity") or {}).get("text") or "").strip().lower()
    payload = {
        "title": str(document.get("title") or "")[:500],
        "summary": summary[:2000],
        "severity": SEVERITIES.get(severity, ""),
        "published": tracking.get("initial_release_date"),
        "cves": sorted(cves),
        "products": [{**products[pid], "cves": sorted(found)} for pid, found in sorted(affected.items())],
    }
    return FeedRecord(source_id=wid, payload=payload, modified_at=parse_datetime(tracking.get("current_release_date")))


class BsiWid(Connector):
    name: ClassVar[str] = FEED
    title: ClassVar[str] = "BSI CERT-Bund (WID)"
    notice: ClassVar[str] = (
        "Advisories of BSI CERT-Bund's Warn- und Informationsdienst (WID), "
        "© Bundesamt für Sicherheit in der Informationstechnik."
    )
    schedule: ClassVar[str] = "5 * * * *"
    interval: ClassVar[timedelta] = timedelta(hours=1)
    allowed_hosts: ClassVar[frozenset[str]] = frozenset({HOST})
    #: The first load walks 600 advisories a run; later runs bring what changed since.
    steady_volume: ClassVar[bool] = False

    BASE: ClassVar[str] = f"https://{HOST}/.well-known/csaf/white/"
    #: The change list is about 0.8 MB, an advisory up to half a megabyte (the Linux kernel's).
    MAX_LIST_BYTES: ClassVar[int] = 32 * 1024 * 1024
    MAX_DOCUMENT_BYTES: ClassVar[int] = 16 * 1024 * 1024
    PAUSE: ClassVar[float] = 1.0
    #: Documents a run reads at most; the next run goes on.
    PER_RUN: ClassVar[int] = 600
    #: How a host answers too many requests.
    THROTTLED: ClassVar[frozenset[int]] = frozenset({403, 429})

    def __init__(self, sleep: Callable[[float], Awaitable[None]] = asyncio.sleep) -> None:
        self._sleep = sleep

    async def fetch(self, ctx: FetchContext) -> AsyncIterator[FeedRecord | RecordProblem]:
        since = str(ctx.cursor.get("since") or "")
        walk = ctx.cursor.get("pass")
        walk = walk if isinstance(walk, dict) else None
        # A walk under way needs the list even if it has not changed.
        response = await ctx.client.get(
            f"{self.BASE}changes.csv",
            max_bytes=self.MAX_LIST_BYTES,
            etag=None if walk else ctx.etag,
            last_modified=None if walk else ctx.last_modified,
        )
        if response.not_modified:
            ctx.mark_not_modified()
            return
        listed = changes(response.content)
        if not listed:
            raise FeedFormatError("BSI's changes.csv lists no advisory")
        fresh = sorted((entry for entry in listed if entry[0] > since), reverse=True)  # newest first
        if walk is not None:
            top = str(walk.get("top") or "")
            below = tuple(str(part) for part in walk.get("below") or ("", ""))
            todo = [entry for entry in fresh if entry[0] <= top and entry < below]
        else:
            top = fresh[0][0] if fresh else since
            todo = fresh
        loading = {"loading": True} if not since else {}  # the first load
        reads = 0
        for changed, path in todo[: self.PER_RUN]:
            if reads:
                await self._sleep(self.PAUSE)
            reads += 1
            found: FeedRecord | RecordProblem | None
            try:
                document = await ctx.client.get(f"{self.BASE}{path}", max_bytes=self.MAX_DOCUMENT_BYTES)
            except FeedError as exc:
                status = exc.status if isinstance(exc, FeedHTTPError) else None
                # A limit: refused, or still failing after the client's retries (429, 5xx).
                if reads > 1 and (status in self.THROTTLED or type(exc) is FeedError):
                    log.warning("bsi_wid.throttled", path=path, status=status, error=str(exc)[:200])
                    ctx.cursor = dict(ctx.progress or ctx.cursor)  # on from here in the next run
                    return
                if status != 404:
                    raise
                found = RecordProblem(path, "listed, but not found", "")
            else:
                try:
                    found = advisory(document.json())
                except ValueError as exc:
                    found = RecordProblem(path, f"not JSON: {exc}", "")
            if found is not None:
                yield found
            ctx.progress = {"since": since, "pass": {"top": top, "below": [changed, path]}, **loading}
        if len(todo) > self.PER_RUN:
            ctx.cursor = {"since": since, "pass": {"top": top, "below": list(todo[self.PER_RUN - 1])}, **loading}
            return
        ctx.cursor = {"since": top}
        ctx.etag = response.etag
        ctx.last_modified = response.last_modified

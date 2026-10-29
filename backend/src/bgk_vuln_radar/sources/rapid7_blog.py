"""Rapid7's blog: its Emergent Threat Response (ETR) posts and its own vulnerability disclosures.

The RSS feed (``www.rapid7.com/rss.xml``, RSS 2.0, about 370 KB) holds the
latest 20 posts, about two and a half weeks. Fetched hourly with
If-Modified-Since: the feed sends Last-Modified and no ETag. Posts are kept by
category: Emergent Threat Response (Rapid7's write-ups on vulnerabilities
exploited or about to be), and Vulnerability Disclosure or Rapid7 Disclosure
(Rapid7's own research); 10 of 20 on 2026-10-26. Metasploit wrap-ups,
research, Patch Tuesday and product posts are skipped: the module metadata
covers new modules sooner, and a Patch Tuesday post names every CVE of the
month.

A post's CVE IDs come from its title and its text; of the post only the guid,
title, link, date, categories and CVE IDs are kept, never the text. Post texts
contain control characters that XML forbids (8 on 2026-10-26); they are removed
before parsing with defusedxml.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from datetime import datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import ClassVar
from xml.etree.ElementTree import Element

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import ParseError, fromstring

from bgk_vuln_radar.sources.base import Connector, FeedFormatError, FeedRecord, FetchContext, RecordProblem

FEED = "rapid7_blog"
#: Categories of the posts kept, and the kind of post each makes.
CATEGORIES = {
    "Emergent Threat Response": "etr",
    "Vulnerability Disclosure": "disclosure",
    "Rapid7 Disclosure": "disclosure",
}
_FORBIDDEN = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
MAX_GUID = 200


def _published(value: str | None) -> datetime | None:
    """``Mon, 26 Oct 2026 18:17:54 GMT``."""
    if not value:
        return None
    try:
        return parsedate_to_datetime(value.strip())
    except TypeError, ValueError, IndexError:
        return None


def _text(item: Element, tag: str) -> str:
    return (item.findtext(tag) or "").strip()


class Rapid7Blog(Connector):
    name: ClassVar[str] = FEED
    title: ClassVar[str] = "Rapid7 blog (emergent threats)"
    schedule: ClassVar[str] = "15 * * * *"
    interval: ClassVar[timedelta] = timedelta(hours=1)
    allowed_hosts: ClassVar[frozenset[str]] = frozenset({"www.rapid7.com"})
    #: How many of the 20 posts are kept depends on what Rapid7 wrote about.
    steady_volume: ClassVar[bool] = False

    URL: ClassVar[str] = "https://www.rapid7.com/rss.xml"
    MAX_BYTES: ClassVar[int] = 2 * 1024 * 1024

    async def fetch(self, ctx: FetchContext) -> AsyncIterator[FeedRecord | RecordProblem]:
        response = await ctx.client.get(
            self.URL, max_bytes=self.MAX_BYTES, etag=ctx.etag, last_modified=ctx.last_modified
        )
        if response.not_modified:
            ctx.mark_not_modified()
            return
        text = _FORBIDDEN.sub("", response.content.decode("utf-8", errors="replace"))
        try:
            root = fromstring(text.encode())
        except (ParseError, DefusedXmlException) as exc:
            raise FeedFormatError(f"Rapid7 blog feed is not RSS: {exc}") from exc
        channel = root.find("channel") if root.tag == "rss" else None
        items = channel.findall("item") if channel is not None else []
        if not items:
            raise FeedFormatError("Rapid7 blog feed has no posts")
        ctx.etag = response.etag
        ctx.last_modified = response.last_modified

        for item in items:
            categories = [category.text.strip() for category in item.findall("category") if category.text]
            kinds = {CATEGORIES[category] for category in categories if category in CATEGORIES}
            if not kinds:
                continue
            guid = _text(item, "guid") or _text(item, "link")
            title = _text(item, "title")
            if not guid or len(guid) > MAX_GUID:
                yield RecordProblem(guid[:MAX_GUID] or None, "post without a usable guid", title[:500])
                continue
            published = _published(item.findtext("pubDate"))
            cves = {found.upper() for found in _CVE.findall(f"{title} {item.findtext('description') or ''}")}
            payload = {
                "guid": guid,
                "title": title[:1000],
                "link": _text(item, "link")[:2000],
                "published": published.isoformat() if published else None,
                "kind": "etr" if "etr" in kinds else "disclosure",
                "categories": [category[:200] for category in categories],
                "cves": sorted(cves),
            }
            yield FeedRecord(source_id=guid, payload=payload, modified_at=published)

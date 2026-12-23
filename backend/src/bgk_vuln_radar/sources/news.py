"""Security news: the IT security press and BSI's notices, for the news board (``api/routes/news.py``).

A list of feeds (RSS, Atom or RDF), fetched hourly with conditional requests.
Of an article only guid, title, link, date and the CVE IDs it names are kept,
never the text. Most press feeds carry only a teaser without the IDs (heise,
golem, BleepingComputer: checked 2026-11-23), so for feeds marked
``fetch_articles`` a new article is fetched once, politely: the site's
robots.txt is respected, requests to one host are at least a second apart (or
the crawl delay the site asks for), the body is capped, and only the IDs found
in it are kept: the IDs of the article's text, not those in the page around it
(navigation, side columns, links to the site's other stories; The Hacker News
lists its trending stories, CVE IDs included, next to every article). An
answer from another page than the article's (a consent or sign-in page the
site sent us to) is not taken for the article. Articles the
feed showed before are not read again (``seen`` in the cursor); a run fetches
at most ``MAX_ARTICLES`` articles, the rest wait for the next hour. One broken
site does not fail the run: it is reported as a problem and the other feeds are
read; a host that could not be reached (a firewall rule missing, say), for its
robots.txt or for an article, is not tried again in that run and its articles
wait.

Each feed names the hosts its articles live on; links elsewhere are kept as
text, not fetched. The feeds are defined here because their hosts need
firewall rules (DEPLOYMENT.md, step 30); which of them are read can be changed
with a release.
"""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import AsyncIterator, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from typing import Any, ClassVar
from urllib.parse import urlsplit
from urllib.robotparser import RobotFileParser
from xml.etree.ElementTree import Element

import structlog
from defusedxml import DefusedXmlException
from defusedxml.ElementTree import ParseError, fromstring

from bgk_vuln_radar.sources.base import Connector, FeedFormatError, FeedRecord, FetchContext, RecordProblem
from bgk_vuln_radar.sources.http import FeedClient, FeedError, FeedHTTPError

log = structlog.get_logger(__name__)

FEED = "news"
CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_FORBIDDEN = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]")
MAX_GUID = 500
MAX_TITLE = 1000
#: What a feed reader asks for: Bürger-CERT answers 406 to the client's default (JSON), seen 2026-11-26.
ACCEPT_FEED = "application/atom+xml, application/rss+xml, application/xml;q=0.9, text/xml;q=0.9, */*;q=0.5"
ACCEPT_PAGE = "text/html, application/xhtml+xml;q=0.9, */*;q=0.5"
ACCEPT_TEXT = "text/plain, */*;q=0.5"


@dataclass(frozen=True, slots=True)
class Feed:
    """A news feed and the hosts its articles live on."""

    name: str
    title: str
    url: str
    hosts: frozenset[str]
    language: str
    #: ``press`` counts towards an announcement (three sites); ``authority`` is one on its own.
    kind: str = "press"
    #: The feed carries teasers without CVE IDs: read each new article once.
    fetch_articles: bool = False
    #: Its articles count as a site telling a story. Not so a service that notes every update of the products
    #: people use: its notes join the stories they belong to, they do not make one bigger.
    counts: bool = True


#: The sites people read, confirmed 2026-11-23 (cve-news-board.md): German and English press, BSI's notices.
FEEDS: tuple[Feed, ...] = (
    Feed(
        "heise",
        "heise Security",
        "https://www.heise.de/security/rss/news-atom.xml",
        frozenset({"www.heise.de", "heise.de"}),
        "de",
        fetch_articles=True,
    ),
    Feed(
        "golem",
        "golem.de Security",
        "https://rss.golem.de/rss.php?tp=sec&feed=RSS2.0",
        frozenset({"rss.golem.de", "www.golem.de", "golem.de"}),
        "de",
        # Teasers only, and the articles are not read: golem.de sends every reader without its consent cookie
        # to the consent page (tracking or the paid subscription; seen 2026-11-26), which is not ours to pass.
    ),
    Feed(
        "bsi_bits",
        "BSI-IT-Sicherheitsmitteilungen (BITS)",
        "https://www.bsi.bund.de/SiteGlobals/Functions/RSSFeed/RSSNewsfeed/RSSNewsfeed_CSW.xml",
        frozenset({"www.bsi.bund.de"}),
        "de",
        kind="authority",
        fetch_articles=True,
    ),
    Feed(
        "buerger_cert",
        "Bürger-CERT",
        "https://wid.cert-bund.de/content/public/buergercert/rss",
        frozenset({"wid.cert-bund.de"}),
        "de",
        counts=False,
    ),
    Feed(
        "bleeping",
        "BleepingComputer",
        "https://www.bleepingcomputer.com/feed/",
        frozenset({"www.bleepingcomputer.com"}),
        "en",
        fetch_articles=True,
    ),
    Feed(
        "thn",
        "The Hacker News",
        "https://feeds.feedburner.com/TheHackersNews",
        frozenset({"feeds.feedburner.com", "thehackernews.com"}),
        "en",
        fetch_articles=True,
    ),
    Feed(
        "register",
        "The Register (security)",
        "https://www.theregister.com/security/headlines.atom",
        # The feed's address redirects to api.theregister.com (seen 2026-11-26); the articles are on www.
        frozenset({"www.theregister.com", "api.theregister.com"}),
        "en",
    ),
    Feed(
        "sans_isc",
        "SANS Internet Storm Center",
        "https://isc.sans.edu/rssfeed_full.xml",
        frozenset({"isc.sans.edu"}),
        "en",
    ),
    Feed(
        "cisa",
        "CISA advisories",
        "https://www.cisa.gov/cybersecurity-advisories/all.xml",
        frozenset({"www.cisa.gov"}),
        "en",
    ),
)
FEEDS_BY_NAME: dict[str, Feed] = {feed.name: feed for feed in FEEDS}


@dataclass(slots=True)
class Item:
    guid: str
    title: str
    link: str
    published: datetime | None
    text: str  # title, summary and content: where the CVE IDs are looked for


def find_cves(*texts: str) -> list[str]:
    return sorted({found.upper() for text in texts for found in CVE.findall(text)})


def _host(url: str) -> str | None:
    """The host an address names ("" for one within the same site); None for what is not an address."""
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return None


class _ArticleText(HTMLParser):
    """The text of a page without what surrounds an article: scripts and styles, navigation, side
    columns and footers, and links to the site's own pages (other stories, with their headlines)."""

    _SKIPPED: ClassVar[frozenset[str]] = frozenset(
        {"script", "style", "noscript", "template", "nav", "aside", "footer"}
    )

    def __init__(self, own_hosts: frozenset[str]) -> None:
        super().__init__(convert_charrefs=True)
        self._own_hosts = own_hosts
        self._skipped = dict.fromkeys(self._SKIPPED, 0)
        self._own_link = False
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in self._skipped:
            self._skipped[tag] += 1
        elif tag == "a":  # links do not nest: a new one ends an unclosed one
            host = _host(dict(attrs).get("href") or "")
            self._own_link = host is not None and (not host or host in self._own_hosts)

    def handle_endtag(self, tag: str) -> None:
        if tag in self._skipped:
            self._skipped[tag] = max(0, self._skipped[tag] - 1)
        elif tag == "a":
            self._own_link = False

    def handle_data(self, data: str) -> None:
        if not self._own_link and not any(self._skipped.values()):
            self.parts.append(data)


def article_cves(page: str, own_hosts: frozenset[str]) -> list[str]:
    """The CVE IDs an article page names in its text, not in the page around it (see ``_ArticleText``)."""
    reader = _ArticleText(own_hosts)
    try:
        reader.feed(page)
        reader.close()
    except (AssertionError, ValueError) as exc:  # markup the parser gives up on: what it read so far counts
        log.info("news.article_markup", error=str(exc)[:200])
    return find_cves(" ".join(reader.parts))


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _text(element: Element) -> str:
    return "".join(element.itertext()).strip()


def _when(value: str) -> datetime | None:
    """RFC 2822 (RSS) or ISO 8601 (Atom, Dublin Core) dates; None for anything else."""
    value = value.strip()
    if not value:
        return None
    try:
        return parsedate_to_datetime(value)
    except TypeError, ValueError, IndexError:
        pass
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def parse_feed(data: bytes) -> list[Item]:
    """The items of an RSS 2.0, RDF or Atom feed, whatever namespaces it uses."""
    try:
        root = fromstring(_FORBIDDEN.sub(b"", data))
    except (ParseError, DefusedXmlException, ValueError) as exc:
        raise FeedFormatError(f"not an XML feed: {exc}") from exc
    items: list[Item] = []
    for element in root.iter():
        if _local(element.tag) not in ("item", "entry"):
            continue
        fields: dict[str, str] = {}
        texts: list[str] = []
        for child in element:
            name = _local(child.tag)
            if name == "title":
                fields["title"] = _text(child)
            elif name == "link":
                href = child.get("href")
                if href and child.get("rel", "alternate") == "alternate":
                    fields.setdefault("link", href.strip())
                elif not href and _text(child):
                    fields.setdefault("link", _text(child))
            elif name in ("guid", "id"):
                fields["guid"] = _text(child)
            elif name in ("pubDate", "published", "updated", "date") and "published" not in fields:
                fields["published"] = child.text or ""
            elif name in ("description", "summary", "encoded", "content"):
                texts.append(_text(child))
        guid = fields.get("guid") or fields.get("link", "")
        title = fields.get("title", "")
        if not guid:
            continue
        items.append(
            Item(
                guid=guid[:MAX_GUID],
                title=title[:MAX_TITLE],
                link=fields.get("link", "")[:2000],
                published=_when(fields.get("published", "")),
                text=" ".join([title, *texts]),
            )
        )
    if not items and _local(root.tag) not in ("rss", "feed", "RDF"):
        raise FeedFormatError(f"not a feed: root element {root.tag!r}")
    return items


class Robots:
    """Each host's robots.txt, read once per run.

    A missing one (404, 410) allows everything; one the site refuses to show (another error status) allows
    nothing; one that could not be fetched at all (no connection, the site failing) says nothing yet:
    ``allows`` answers None and the article waits for a later run.
    """

    _CLOSED: ClassVar[tuple[str, ...]] = ("User-agent: *", "Disallow: /")

    def __init__(self, client: FeedClient, agent: str) -> None:
        self._client = client
        self._agent = agent
        self._parsers: dict[str, RobotFileParser | None] = {}

    async def _parser(self, host: str) -> RobotFileParser | None:
        if host not in self._parsers:
            self._parsers[host] = await self._read(host)
        return self._parsers[host]

    async def _read(self, host: str) -> RobotFileParser | None:
        lines: Iterable[str]
        try:
            response = await self._client.get(f"https://{host}/robots.txt", max_bytes=256 * 1024, accept=ACCEPT_TEXT)
            lines = response.content.decode("utf-8", errors="replace").splitlines()
        except FeedHTTPError as exc:
            lines = [] if exc.status in (404, 410) else self._CLOSED
        except FeedError as exc:
            log.info("news.robots_unreachable", host=host, error=str(exc)[:200])
            return None
        parser = RobotFileParser()
        parser.parse(lines)
        return parser

    async def allows(self, url: str) -> bool | None:
        host = urlsplit(url).hostname or ""
        parser = await self._parser(host)
        return None if parser is None else parser.can_fetch(self._agent, url)

    async def delay(self, host: str) -> float:
        parser = await self._parser(host)
        asked = parser.crawl_delay(self._agent) if parser is not None else None
        return max(SecurityNews.MIN_DELAY, float(asked or 0))


class SecurityNews(Connector):
    name: ClassVar[str] = FEED
    title: ClassVar[str] = "Security news (press and BSI notices)"
    schedule: ClassVar[str] = "40 * * * *"
    interval: ClassVar[timedelta] = timedelta(hours=1)
    allowed_hosts: ClassVar[frozenset[str]] = frozenset().union(*(feed.hosts for feed in FEEDS))
    #: What the sites publish varies; a feed that was not modified brings nothing.
    steady_volume: ClassVar[bool] = False
    #: A run reads up to 60 articles a second apart and yields a few hundred records at most, fewer than one
    #: batch of the runner: it renews its lease only at the end. Longer than the default, shorter than the hour
    #: between two runs (the first run in production, with hosts the firewall still closed, took longer than 15
    #: minutes and was taken for dead).
    lease: ClassVar[timedelta] = timedelta(minutes=55)

    MAX_BYTES: ClassVar[int] = 4 * 1024 * 1024
    ARTICLE_MAX_BYTES: ClassVar[int] = 2 * 1024 * 1024
    #: Articles read per run; the rest are read in the next hour.
    MAX_ARTICLES: ClassVar[int] = 60
    #: Seconds between two requests to one host, unless its robots.txt asks for more.
    MIN_DELAY: ClassVar[float] = 1.0
    #: Guids remembered per feed, so an article is read once; feeds show 10 to 50 items.
    REMEMBERED: ClassVar[int] = 500
    #: Raised when the reading of articles changes: the articles still in the feeds are then read once more,
    #: and their records corrected (2: the IDs of the article's text only, 2026-11-26).
    READER: ClassVar[int] = 2

    def __init__(self) -> None:
        self._last_request: dict[str, float] = {}
        self._articles = 0
        #: Hosts a connection failed to in this run (closed by the firewall, down): their other articles wait
        #: for the next run instead of each waiting out a timeout.
        self._unreachable: set[str] = set()

    async def _pace(self, host: str, delay: float) -> None:
        wait = self._last_request.get(host, 0.0) + delay - time.monotonic()
        if wait > 0:
            await asyncio.sleep(wait)
        self._last_request[host] = time.monotonic()

    async def _article_cves(
        self, ctx: FetchContext, feed: Feed, item: Item, robots: Robots
    ) -> tuple[list[str], bool] | None:
        """The CVE IDs of the article itself and whether it was read; None if the article waits for the
        next run: this run has read its share, or the host could not be reached (for its robots.txt or
        for the article). An article the site's robots.txt closes, one the site does not hand out, and
        one answered with another page count as not read, without IDs: the feed's text has to do."""
        host = _host(item.link)
        if not host or host not in feed.hosts or urlsplit(item.link).scheme != "https":
            return [], False
        if self._articles >= self.MAX_ARTICLES or host in self._unreachable:
            return None
        allowed = await robots.allows(item.link)
        if allowed is None:
            self._unreachable.add(host)
            return None
        if not allowed:
            return [], False
        await self._pace(host, await robots.delay(host))
        self._articles += 1
        try:
            response = await ctx.client.get(item.link, max_bytes=self.ARTICLE_MAX_BYTES, accept=ACCEPT_PAGE)
        except FeedHTTPError as exc:
            log.info("news.article_unavailable", feed=feed.name, status=exc.status)
            return [], False  # the page is gone or closed: the feed's text has to do
        except FeedError as exc:
            log.info("news.host_unreachable", feed=feed.name, host=host, error=str(exc)[:200])
            self._unreachable.add(host)
            return None
        if urlsplit(response.url).path.rstrip("/") != urlsplit(item.link).path.rstrip("/"):
            # Sent to another page (to consent, to sign in): that is not the article.
            log.info("news.article_redirected", feed=feed.name, host=host)
            return [], False
        return article_cves(response.content.decode("utf-8", errors="replace"), feed.hosts), True

    async def fetch(self, ctx: FetchContext) -> AsyncIterator[FeedRecord | RecordProblem]:
        cursors: dict[str, dict[str, Any]] = {name: dict(state) for name, state in ctx.cursor.get("feeds", {}).items()}
        agent = ctx.settings.http_user_agent if ctx.settings is not None else "bgk-vuln-radar"
        robots = Robots(ctx.client, agent)
        failed: list[str] = []
        read = 0
        for feed in FEEDS:
            state = cursors.setdefault(feed.name, {})
            if feed.fetch_articles and state.get("reader") != self.READER:
                state.clear()  # read by an earlier version: what the feed shows is read again
                state["reader"] = self.READER
            try:
                response = await ctx.client.get(
                    feed.url,
                    max_bytes=self.MAX_BYTES,
                    etag=state.get("etag"),
                    last_modified=state.get("last_modified"),
                    accept=ACCEPT_FEED,
                )
                if response.not_modified:
                    continue
                items = parse_feed(response.content)
            except (FeedError, FeedFormatError) as exc:
                failed.append(feed.name)
                yield RecordProblem(feed.name, f"{feed.title}: {exc}"[:500])
                continue
            read += 1
            seen: list[str] = [guid for guid in state.get("seen", []) if isinstance(guid, str)]
            known = set(seen)
            waiting = False
            for item in items:
                if item.guid in known:
                    continue
                cves = find_cves(item.text)
                text_fetched = False
                if not cves and feed.fetch_articles and item.link:
                    found = await self._article_cves(ctx, feed, item, robots)
                    if found is None:
                        waiting = True
                        continue  # the article waits for the next run; the guid stays unknown
                    cves, text_fetched = found
                known.add(item.guid)
                seen.append(item.guid)
                yield FeedRecord(
                    source_id=f"{feed.name}:{item.guid}",
                    payload={
                        "feed": feed.name,
                        "guid": item.guid,
                        "title": item.title,
                        "link": item.link,
                        "published": item.published.isoformat() if item.published else None,
                        "language": feed.language,
                        "kind": feed.kind,
                        "cves": cves,
                        "text_fetched": text_fetched,
                    },
                    modified_at=item.published,
                )
            # While articles wait, the feed is asked for in full again: "not modified" would leave them unread.
            state.update(
                {
                    "etag": None if waiting else response.etag,
                    "last_modified": None if waiting else response.last_modified,
                    "seen": seen[-self.REMEMBERED :],
                }
            )
        if failed and len(failed) == len(FEEDS):
            raise FeedFormatError("no news feed could be read: " + ", ".join(failed))
        if read == 0 and not failed:
            ctx.mark_not_modified()
        ctx.cursor = {**ctx.cursor, "feeds": cursors}


def feed_titles(names: Iterable[str]) -> list[str]:
    """The feeds' titles for names, for the board."""
    return [FEEDS_BY_NAME[name].title if name in FEEDS_BY_NAME else name for name in names]

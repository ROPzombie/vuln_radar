"""The news board: feeds read, articles fetched once and politely, CVEs clustered, our findings attached."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import NewsArticle, NewsArticleCve, SourceState
from bgk_vuln_radar.normalize.runner import normalize
from bgk_vuln_radar.sources.news import SecurityNews
from bgk_vuln_radar.sources.runner import run_connector
from findings_scenario import cve, two_teams
from matching_scenario import add_software
from news_scenario import ORDINARY, tell

from conftest import create_site, login, sign_in_as

pytestmark = pytest.mark.db

NOW = datetime.now(UTC) - timedelta(hours=2)
RFC = format_datetime(NOW)
ISO = NOW.isoformat()


def rss(title: str, items: list[tuple[str, str, str]]) -> bytes:
    body = "".join(
        f"<item><title>{t}</title><link>{link}</link><guid>{link}</guid><pubDate>{RFC}</pubDate>"
        f"<description>{text}</description></item>"
        for t, link, text in items
    )
    return f'<?xml version="1.0"?><rss version="2.0"><channel><title>{title}</title>{body}</channel></rss>'.encode()


def atom(title: str, items: list[tuple[str, str, str]]) -> bytes:
    body = "".join(
        f'<entry><id>{link}</id><title>{t}</title><link rel="alternate" href="{link}"/>'
        f"<published>{ISO}</published><content>{text}</content></entry>"
        for t, link, text in items
    )
    return (
        f'<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>{title}</title>{body}</feed>'.encode()
    )


REGISTER_API = "https://api.theregister.com/api/v1/article?remapper=rss&query=tag:security"
HEISE_FEED = "https://www.heise.de/security/rss/news-atom.xml"
HEISE_PAGE = "https://www.heise.de/news/widget-1.html"


class Press:
    """The sites as the connector sees them: feeds, robots.txt files and article pages."""

    def __init__(self) -> None:
        self.requests: Counter[str] = Counter()
        self.feeds = {
            # teasers without IDs; the articles name CVE-2025-1001 (Widget's P2 in the scenario)
            "https://www.heise.de/security/rss/news-atom.xml": atom(
                "heise", [("Lücke in Widget", "https://www.heise.de/news/widget-1.html", "Teaser")]
            ),
            # teasers too, but golem.de's articles sit behind a consent page: listed, never read
            "https://rss.golem.de/rss.php?tp=sec&feed=RSS2.0": rss(
                "golem", [("Widget angreifbar", "https://www.golem.de/news/widget.html", "Teaser")]
            ),
            # BleepingComputer forbids crawling in this test: its article stays unread
            "https://www.bleepingcomputer.com/feed/": rss(
                "bleeping", [("Widget flaw exploited", "https://www.bleepingcomputer.com/news/widget/", "Teaser")]
            ),
            # full text with the ID in the feed: no fetch needed; the feed's address redirects to this one
            REGISTER_API: atom(
                "register",
                [("Widget bug", "https://www.theregister.com/2026/11/23/widget/", "Patch CVE-2025-1001 now")],
            ),
            "https://isc.sans.edu/rssfeed_full.xml": rss(
                "sans", [("Widget diary", "https://isc.sans.edu/diary/1", "Exploits for CVE-2025-1001 seen")]
            ),
            # consumer warnings without IDs; the server answers 406 to a client asking for JSON
            "https://wid.cert-bund.de/content/public/buergercert/rss": rss(
                "buerger", [("Widget: Update", "https://wid.cert-bund.de/portal/wid/buergercert/details?uuid=1", "")]
            ),
            # one site only: a mention; a CVE the radar knows nothing about
            "https://feeds.feedburner.com/TheHackersNews": rss(
                "thn", [("Gadget hole", "https://thehackernews.com/2026/11/gadget.html", "Tracked as CVE-2025-2001")]
            ),
            # BSI's notice: an announcement on its own, no CVE in feed or page
            "https://www.bsi.bund.de/SiteGlobals/Functions/RSSFeed/RSSNewsfeed/RSSNewsfeed_CSW.xml": rss(
                "BITS",
                [("Version 1.0: Widget - Kritische Schwachstelle", "https://www.bsi.bund.de/bits/widget.html", "")],
            ),
        }
        self.pages = {
            # the article, and next to it the site's other stories: Gadget's CVE is not this article's
            "https://www.heise.de/news/widget-1.html": (
                b"<html><article>Die Schwachstelle CVE-2025-1001 ...</article>"
                b'<div class="trending"><a href="https://www.heise.de/news/gadget.html">CVE-2025-2001 in Gadget</a>'
                b"</div></html>"
            ),
            "https://www.golem.de/news/widget.html": b"<html>CVE-2025-1001 in Widget</html>",
            "https://www.bleepingcomputer.com/news/widget/": b"<html>CVE-2025-1001</html>",
            "https://www.bsi.bund.de/bits/widget.html": b"<html>Die Sicherheitsmitteilung ohne CVE-Nummer.</html>",
        }
        self.robots = {
            "www.bleepingcomputer.com": b"User-agent: *\nDisallow: /\n",
            "www.golem.de": b"User-agent: *\nCrawl-delay: 0\nDisallow: /search/\n",
        }

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.requests[url] += 1
        if request.url.path == "/robots.txt":
            body = self.robots.get(request.url.host)
            return httpx.Response(200, content=body) if body else httpx.Response(404)
        if url == "https://www.theregister.com/security/headlines.atom":
            return httpx.Response(302, headers={"Location": REGISTER_API})
        if url in self.feeds:
            if "application/rss+xml" not in request.headers.get("Accept", ""):
                return httpx.Response(406)
            if request.headers.get("If-None-Match") == '"v1"':
                return httpx.Response(304)
            return httpx.Response(
                200, content=self.feeds[url], headers={"ETag": '"v1"', "Content-Type": "application/xml"}
            )
        if url in self.pages:
            return httpx.Response(200, content=self.pages[url], headers={"Content-Type": "text/html"})
        return httpx.Response(404)


async def run(press: Press, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings) -> dict[str, object]:
    async with httpx.AsyncClient(transport=httpx.MockTransport(press.handler)) as http:
        summary = await run_connector(SecurityNews(), sessionmaker, http, settings)
    await normalize(sessionmaker, "news")
    return summary.as_dict()


async def test_articles_are_read_once_politely_and_clustered_into_the_board(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    await two_teams(sessionmaker)  # site BGA with findings of CVE-2025-1001 (Widget) and CVE-2025-2001 (Gadget)
    press = Press()
    summary = await run(press, sessionmaker, settings)
    assert summary["status"] == "success"
    assert summary["problems"] == 1  # CISA answered 404: reported, the run went on
    # Teasers were read once each, where robots.txt allows it; the full-text feed needed no fetch.
    assert press.requests[HEISE_PAGE] == 1
    assert press.requests["https://www.bleepingcomputer.com/news/widget/"] == 0
    assert press.requests["https://www.theregister.com/2026/11/23/widget/"] == 0
    assert press.requests["https://www.heise.de/robots.txt"] == 1
    # golem.de is listed by its feed alone: neither its articles nor its robots.txt are asked for.
    assert press.requests["https://www.golem.de/news/widget.html"] == 0
    assert press.requests["https://www.golem.de/robots.txt"] == 0

    async with sessionmaker() as db:
        articles = {a.feed: a for a in await db.scalars(select(NewsArticle))}
        named = set(await db.scalars(select(NewsArticleCve.cve_id)))
    assert set(articles) == {"heise", "golem", "bleeping", "register", "thn", "bsi_bits", "sans_isc", "buerger_cert"}
    assert (articles["heise"].text_fetched, articles["register"].text_fetched, articles["bleeping"].text_fetched) == (
        True,
        False,
        False,
    )
    assert named == {"CVE-2025-1001", "CVE-2025-2001"}

    # The second run: the feeds are unchanged (304), nothing is read or stored again.
    before = dict(press.requests)
    summary = await run(press, sessionmaker, settings)
    assert summary["records_changed"] == 0
    assert press.requests[HEISE_PAGE] == before[HEISE_PAGE]

    await login(client, await make_admin())  # type: ignore[misc]
    board = (await client.get("/api/news", params={"hours": 72})).json()
    assert board["all_sites"] is True
    announced = {item["key"]: item for item in board["announcements"]}
    mentioned = {item["key"]: item for item in board["mentions"]}
    widget = announced["cve:CVE-2025-1001"]
    three = {"heise Security", "The Register (security)", "SANS Internet Storm Center"}  # not Bleeping, not golem
    assert set(widget["sites"]) == three
    assert widget["kev"] is False and widget["cvss_score"] == 9.8
    assert widget["findings"] == [{"site": "bga", "name": "BGA", "open": 1}]
    assert {a["site"] for a in widget["articles"]} == three
    assert all(a["link"].startswith("https://") for a in widget["articles"])
    notice = next(item for key, item in announced.items() if key.startswith("notice:"))
    assert (notice["kind"], notice["title"], notice["cve_id"]) == (
        "notice",
        "Version 1.0: Widget - Kritische Schwachstelle",
        None,
    )
    gadget = mentioned["cve:CVE-2025-2001"]
    # heise's page links to its Gadget story next to the article: that does not make the article name the CVE.
    assert (gadget["sites"], gadget["announcement"]) == (["The Hacker News"], False)
    assert gadget["findings"] == [{"site": "bga", "name": "BGA", "open": 1}]
    # Outside the window: nothing.
    assert (await client.get("/api/news", params={"hours": 1})).json()["announcements"] == []
    # Four weeks are the longest period.
    month = await client.get("/api/news", params={"hours": 24 * 28})
    assert (month.status_code, "cve:CVE-2025-1001" in {i["key"] for i in month.json()["announcements"]}) == (200, True)
    assert (await client.get("/api/news", params={"hours": 24 * 28 + 1})).status_code == 422


async def test_an_unreachable_host_costs_one_timeout_per_run(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A host the firewall still closes: its articles wait for the next run instead of each timing out."""
    from bgk_vuln_radar.sources import http as feed_http

    monkeypatch.setattr(feed_http, "MAX_RETRY_WAIT_SECONDS", 0.01)  # the client's retries, without the waiting
    press = Press()
    press.feeds["https://www.heise.de/security/rss/news-atom.xml"] = atom(
        "heise",
        [
            ("Eins", "https://www.heise.de/news/eins.html", "Teaser"),
            ("Zwei", "https://www.heise.de/news/zwei.html", "Teaser"),
            ("Drei", "https://www.heise.de/news/drei.html", "Teaser"),
        ],
    )
    pages = press.pages
    inner = press.handler

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "www.heise.de" and request.url.path.startswith("/news/"):
            press.requests[str(request.url)] += 1
            raise httpx.ConnectTimeout("closed")
        return inner(request)

    press.handler = handler  # type: ignore[method-assign]
    async with httpx.AsyncClient(transport=httpx.MockTransport(press.handler)) as http:
        summary = await run_connector(SecurityNews(), sessionmaker, http, settings)
    assert summary.status == "success"
    tried = {url for url in press.requests if "heise.de/news/" in url}
    assert tried == {
        "https://www.heise.de/news/eins.html"
    }  # the first article (with the client's retries); the others waited
    async with sessionmaker() as db:
        stored = {a.guid for a in await db.scalars(select(NewsArticle).where(NewsArticle.feed == "heise"))}
    assert stored == set()  # nothing of heise stored yet: all three wait for the next run
    del pages  # the pages were never asked for


async def heise_articles(sessionmaker: async_sessionmaker[AsyncSession]) -> list[tuple[bool, list[str]]]:
    async with sessionmaker() as db:
        found = list(await db.scalars(select(NewsArticle).where(NewsArticle.feed == "heise")))
        return [
            (
                article.text_fetched,
                sorted(await db.scalars(select(NewsArticleCve.cve_id).where(NewsArticleCve.article_id == article.id))),
            )
            for article in found
        ]


async def test_an_article_waits_while_the_sites_robots_txt_cannot_be_fetched(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """In production the firewall let the feed's host through and not yet the articles': the articles
    were stored as unread for good. They wait now, and the unchanged feed is read again for them."""
    from bgk_vuln_radar.sources import http as feed_http

    monkeypatch.setattr(feed_http, "MAX_RETRY_WAIT_SECONDS", 0.01)
    press = Press()
    inner = press.handler
    closed = True

    def handler(request: httpx.Request) -> httpx.Response:
        if closed and request.url.host == "www.heise.de" and request.url.path == "/robots.txt":
            raise httpx.ConnectTimeout("closed")
        return inner(request)

    press.handler = handler  # type: ignore[method-assign]
    await run(press, sessionmaker, settings)
    assert press.requests[HEISE_PAGE] == 0
    assert await heise_articles(sessionmaker) == []

    closed = False
    await run(press, sessionmaker, settings)  # the feed has not changed; it is asked for in full all the same
    assert press.requests[HEISE_PAGE] == 1
    assert await heise_articles(sessionmaker) == [(True, ["CVE-2025-1001"])]


async def test_a_consent_page_is_not_taken_for_the_article(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    """golem.de answers every article with a redirect to its consent page (2026-11-26)."""
    press = Press()
    inner = press.handler
    consent = "https://www.heise.de/consent?from=widget-1"
    press.pages[consent] = b"<html>Mit Tracking lesen. Aktuell: CVE-2025-2001</html>"

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == HEISE_PAGE:
            press.requests[HEISE_PAGE] += 1
            return httpx.Response(302, headers={"Location": consent})
        return inner(request)

    press.handler = handler  # type: ignore[method-assign]
    await run(press, sessionmaker, settings)
    assert (press.requests[HEISE_PAGE], press.requests[consent]) == (1, 1)
    assert await heise_articles(sessionmaker) == [(False, [])]  # listed with the feed's text, not read


async def test_articles_read_by_an_earlier_version_are_read_once_more(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    """The first version took the IDs of the whole page; what the feeds still show is read again and corrected."""
    press = Press()
    await run(press, sessionmaker, settings)
    async with sessionmaker() as db:
        state = await db.get(SourceState, "news")
        assert state is not None
        feeds = dict(state.cursor["feeds"])
        assert feeds["heise"]["reader"] == SecurityNews.READER and "reader" not in feeds["golem"]
        feeds["heise"] = {
            key: value for key, value in feeds["heise"].items() if key != "reader"
        }  # as version 1 left it
        state.cursor = {**state.cursor, "feeds": feeds}
        await db.commit()

    summary = await run(press, sessionmaker, settings)
    assert press.requests[HEISE_PAGE] == 2
    assert summary["records_changed"] == 0  # read again, and the same as before
    await run(press, sessionmaker, settings)
    assert press.requests[HEISE_PAGE] == 2  # once


async def test_stories_without_a_cve_and_headlines_that_join_one(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    await cve(sessionmaker, "CVE-2025-3001", "Zetaware9", "2.0", 7.5)  # the vulnerability data knows the product
    found = await two_teams(sessionmaker)  # site BGA with findings of CVE-2025-1001 and CVE-2025-1002
    await add_software(
        sessionmaker,
        found["site"],
        [
            ("Zeta GmbH", "Zetaware9 Client", "8.1", "Windows 11"),
            ("Blorb AG", "Blorbix7 Server", "3.2", "Ubuntu Linux 24.04"),
        ],
    )
    listed = ["CVE-2025-1002", "CVE-2020-0001", "CVE-2020-0002", "CVE-2020-0003"]
    await tell(
        sessionmaker,
        [
            *ORDINARY,
            # A breach, no CVE: three sites tell it; golem's advert does not.
            ("heise", "Zetaware9: Kundendaten entfleucht", 5, []),
            ("golem", "Hacker bei Zetaware9 von Vaultix24 eingedrungen", 4, []),
            ("register", "Hackers help themselves to Zetaware9's source code", 3, []),
            ("thn", "Vaultix24 Confirms Breach", 2.5, []),  # the maker's name, not the product's
            ("register", "Vaults are safe, vendor says after intruders help themselves", 2.4, []),  # words only
            ("golem", "Anzeige: Zetaware9 sicher betreiben", 2, []),
            # A breach three sites tell, at something nobody here has: news, and not the radar's.
            ("heise", "Corvex99: Behörde gehackt", 5, []),
            ("bleeping", "Corvex99 agency breached", 4, []),
            ("register", "Corvex99 says sorry", 3, []),
            # A CVE two sites name; golem's teaser, without the ID, tells the same story.
            ("heise", "Quuxgate8: Angreifer attackieren Firewalls", 9, ["CVE-2025-1001"]),
            ("bleeping", "Quuxgate8 flaw exploited in attacks", 8, ["CVE-2025-1001"]),
            ("golem", "Quuxgate8: Hersteller patcht erst nach Monaten", 7, []),
            # An article that lists four CVEs is about something else than each of them.
            ("thn", "Hackers compromise Blorbix7 management servers", 12, listed),
            ("golem", "22 Organisationen über Blorbix7 gehackt", 11, []),
            ("buerger_cert", "Blorbix7 Desktop: Schwachstelle ermöglicht Codeausführung", 10, []),
            # Two sites and nothing but common words in common.
            ("heise", "Microsoft warnt vor Angriffen auf Windows", 6, []),
            ("register", "Microsoft fixes Windows bug", 6, []),
        ],
    )

    await login(client, await make_admin())  # type: ignore[misc]
    board = (await client.get("/api/news", params={"hours": 24})).json()
    announced = {item["key"]: item for item in board["announcements"]}
    mentioned = {item["key"]: item for item in board["mentions"]}
    assert set(announced) == {"story:zetaware9", "cve:CVE-2025-1001"}

    breach = announced["story:zetaware9"]
    assert (breach["kind"], breach["label"], breach["cve_id"]) == ("story", "Zetaware9 · Vaultix24", None)
    assert breach["sites"] == ["heise Security", "golem.de Security", "The Register (security)", "The Hacker News"]
    # Newest first; without the advert, and without the headline that shares ordinary words only
    # ("help themselves"): words of the language never make a story.
    assert [a["title"] for a in breach["articles"]] == [
        "Vaultix24 Confirms Breach",
        "Hackers help themselves to Zetaware9's source code",
        "Hacker bei Zetaware9 von Vaultix24 eingedrungen",
        "Zetaware9: Kundendaten entfleucht",
    ]
    # Named after the newest headline that carries the story's name, not after one that came along.
    assert breach["title"] == "Hackers help themselves to Zetaware9's source code"
    # Why it is on the board: software of the site carries the story's name.
    assert breach["software"] == [{"site": "bga", "name": "BGA", "entries": 1}]
    # The breach at something nobody has is not on the board, whoever tells it.
    assert not any("corvex" in key for key in [*announced, *mentioned])

    # golem's teaser makes the CVE's third site; the item is still named after an article that names the CVE.
    widget = announced["cve:CVE-2025-1001"]
    assert set(widget["sites"]) == {"heise Security", "BleepingComputer", "golem.de Security"}
    assert {a["site"]: a["by_title"] for a in widget["articles"]} == {
        "heise Security": False,
        "BleepingComputer": False,
        "golem.de Security": True,
    }
    assert widget["title"] == "Quuxgate8 flaw exploited in attacks"
    assert widget["findings"] == [{"site": "bga", "name": "BGA", "open": 1}]

    # The listing article is a member of the story its headline tells; the CVEs it lists stay its own.
    hack = mentioned["story:blorbix7"]
    assert set(hack["sites"]) == {"The Hacker News", "golem.de Security", "Bürger-CERT"}
    assert hack["announcement"] is False  # Bürger-CERT's note joins, it does not count as a site
    assert hack["software"] == [{"site": "bga", "name": "BGA", "entries": 1}]
    for cve_id in listed:
        assert mentioned[f"cve:{cve_id}"]["sites"] == ["The Hacker News"]
        assert not any(a["by_title"] for a in mentioned[f"cve:{cve_id}"]["articles"])
    assert {key for key in mentioned if key.startswith("story:")} == {"story:blorbix7"}  # none about Microsoft

    # A story is on the board of those whose software it is about: a team's member sees the team's software,
    # and these entries are no team's.
    await sign_in_as(client, sessionmaker, settings, name="w", team_roles={"bga/windows": "analyst"})
    board = (await client.get("/api/news", params={"hours": 24})).json()
    assert board["all_sites"] is False
    assert not any(item["kind"] == "story" for item in [*board["announcements"], *board["mentions"]])
    assert any(item["key"] == "cve:CVE-2025-1001" for item in board["announcements"])  # the CVEs are everybody's
    await sign_in_as(client, sessionmaker, settings, name="a", site_roles={"bga": "analyst"})
    board = (await client.get("/api/news", params={"hours": 24})).json()
    breach = next(item for item in board["announcements"] if item["key"] == "story:zetaware9")
    assert breach["software"] == [{"site": "bga", "name": "BGA", "entries": 1}]


async def test_a_young_board_tells_stories_by_names_only(
    client: httpx.AsyncClient, make_admin: Callable[..., object], sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    """Without weeks of headlines nothing can be called uncommon: two ordinary words in common are not a story."""
    site = await create_site(sessionmaker, "bga")
    await add_software(sessionmaker, site, [("Zeta GmbH", "Zetaware9 Client", "8.1", "Windows 11")])
    await tell(
        sessionmaker,
        [
            ("heise", "Zetaware9: Kundendaten entfleucht", 5, []),
            ("register", "Hackers help themselves to Zetaware9's source code", 3, []),
            ("heise", "Treasury meldet Einbruch bei Finanzaufsicht", 4, []),
            ("register", "Treasury watchdog Finanzaufsicht hit", 4, []),
        ],
    )
    await login(client, await make_admin())  # type: ignore[misc]
    board = (await client.get("/api/news", params={"hours": 24})).json()
    assert board["announcements"] == []
    assert [item["key"] for item in board["mentions"]] == ["story:zetaware9"]

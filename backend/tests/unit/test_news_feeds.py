"""Parsing the press feeds: RSS 2.0, Atom and RDF, the CVE IDs in them, the dates."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from bgk_vuln_radar.sources.base import FeedFormatError
from bgk_vuln_radar.sources.news import FEEDS, FEEDS_BY_NAME, SecurityNews, article_cves, find_cves, parse_feed

RSS = b"""<?xml version="1.0" encoding="ISO-8859-1"?>
<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/">
<channel><title>golem.de Security</title>
<item><title>L\xfccke in Foo</title><link>https://www.golem.de/news/foo-2611-1.html</link>
<guid isPermaLink="false">golem-1</guid><pubDate>Mon, 23 Nov 2026 12:00:00 +0100</pubDate>
<description>Teaser ohne ID\x01</description></item>
<item><title>CVE-2026-1234 bedroht Bar</title><link>https://www.golem.de/news/bar.html</link>
<pubDate>Sun, 22 Nov 2026 09:30:00 +0100</pubDate>
<content:encoded>Auch cve-2026-1235 wird genannt.</content:encoded></item>
</channel></rss>"""

ATOM = b"""<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"><title>heise Security</title>
<entry><id>https://www.heise.de/-123</id><title>Patch jetzt</title>
<link rel="alternate" href="https://www.heise.de/news/Patch-jetzt-123.html"/>
<link rel="enclosure" href="https://www.heise.de/img.jpg"/>
<published>2026-11-23T12:26:00+01:00</published><updated>2026-11-23T13:00:00+01:00</updated>
<summary>Teaser.</summary></entry></feed>"""

RDF = b"""<?xml version="1.0"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns="http://purl.org/rss/1.0/" xmlns:dc="http://purl.org/dc/elements/1.1/">
<channel rdf:about="x"><title>RDF</title></channel>
<item rdf:about="https://isc.sans.edu/diary/1"><title>Diary</title><link>https://isc.sans.edu/diary/1</link>
<dc:date>2026-11-22T20:00:00Z</dc:date><description>About CVE-2026-9999.</description></item>
</rdf:RDF>"""


def test_rss_items_with_their_ids_dates_and_texts() -> None:
    items = parse_feed(RSS)
    assert [i.guid for i in items] == ["golem-1", "https://www.golem.de/news/bar.html"]  # the link stands in for a guid
    assert items[0].title == "Lücke in Foo"  # the feed's own encoding is honoured
    assert items[0].published == datetime(2026, 11, 23, 11, 0, tzinfo=UTC)
    assert find_cves(items[0].text) == []
    assert find_cves(items[1].text) == ["CVE-2026-1234", "CVE-2026-1235"]  # title and content, upper-cased


def test_atom_entries_take_the_alternate_link_and_the_published_date() -> None:
    (item,) = parse_feed(ATOM)
    assert (item.guid, item.link) == ("https://www.heise.de/-123", "https://www.heise.de/news/Patch-jetzt-123.html")
    assert item.published == datetime(2026, 11, 23, 11, 26, tzinfo=UTC)


def test_rdf_items_and_dublin_core_dates() -> None:
    (item,) = parse_feed(RDF)
    assert item.published == datetime(2026, 11, 22, 20, 0, tzinfo=UTC)
    assert find_cves(item.text) == ["CVE-2026-9999"]


def test_not_a_feed() -> None:
    with pytest.raises(FeedFormatError):
        parse_feed(b"<html><body>maintenance</body></html>")
    with pytest.raises(FeedFormatError):
        parse_feed(b"not xml at all")


def test_the_feeds_hosts_are_the_connectors_allowed_hosts() -> None:
    hosts = set().union(*(feed.hosts for feed in FEEDS))
    assert hosts == set(SecurityNews.allowed_hosts)
    assert {"www.heise.de", "www.bsi.bund.de", "www.bleepingcomputer.com", "isc.sans.edu"} <= hosts
    assert len({feed.name for feed in FEEDS}) == len(FEEDS)


PAGE = """<html><head><title>Widget: Angreifer nutzen L\u00fccke aus</title>
<script type="application/ld+json">{"related": "CVE-2026-0001 in Gadget"}</script><style>.cve-2026-0002 {}</style>
</head><body>
<nav><a href="/thema/CVE-2026-0003">CVE-2026-0003</a></nav>
<header><h1>Widget: Angreifer nutzen CVE-2026-1111 aus</h1></header>
<article><p>Die L\u00fccke CVE-2026-1111 und
<a href="https://nvd.nist.gov/vuln/detail/CVE-2026-1112">cve-2026-1112</a> betreffen Widget.
Siehe auch <a href="/news/gadget.html">CVE-2026-0004 in Gadget</a> und
<a href="https://www.heise.de/news/more.html"><h3>Noch eine: CVE-2026-0005</h3></a>.</p>
<aside>Meistgelesen: CVE-2026-0006</aside></article>
<div class="sidebar"><a href='https://www.heise.de/news/trend.html'>Trending: CVE-2026-0007
<a href="https://example.org/advisory">extern: CVE-2026-1113</a> danach CVE-2026-1114</div>
<footer>CVE-2026-0008</footer></body></html>"""


def test_an_article_names_the_ids_of_its_text_not_of_the_page_around_it() -> None:
    """The Hacker News lists its trending stories, with their CVE IDs, next to every article."""
    hosts = FEEDS_BY_NAME["heise"].hosts
    # Kept: the heading, the text, a link elsewhere (an unclosed link ends where the next one starts).
    # Dropped: scripts and styles, navigation, the aside, the footer, links to the site's own stories.
    assert article_cves(PAGE, hosts) == ["CVE-2026-1111", "CVE-2026-1112", "CVE-2026-1113", "CVE-2026-1114"]
    assert find_cves(PAGE) != article_cves(PAGE, hosts)  # the whole page names twelve
    assert article_cves("Plain text naming CVE-2026-2222.", hosts) == ["CVE-2026-2222"]
    assert article_cves("", hosts) == []
    # Broken markup is read as far as it goes: stray end tags, a link that is no address, an unclosed element.
    broken = "<p>x </nav></aside></a> CVE-2026-3333 <a href='https://[bad'>CVE-2026-3334</a> <b>CVE-2026-3335 <![if"
    assert article_cves(broken, hosts) == ["CVE-2026-3333", "CVE-2026-3334", "CVE-2026-3335"]


def test_golem_is_listed_by_its_feed_alone_and_the_register_follows_its_redirect() -> None:
    assert FEEDS_BY_NAME["golem"].fetch_articles is False  # its articles sit behind a consent page
    assert "api.theregister.com" in SecurityNews.allowed_hosts

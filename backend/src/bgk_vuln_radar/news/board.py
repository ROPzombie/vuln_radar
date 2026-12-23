"""The news board: what the IT security press writes about, clustered, with links and what a viewer has of it.

An item is a CVE the sites name, a notice of an authority (BSI BITS), or a story
without a CVE that two sites or more tell (``news/stories.py`` reads that from
the headlines) **and that concerns the viewer**: software they may see carries
the story's name. A breach at an authority or the doings of a gang are news,
and not the radar's: the first board that showed every story showed mostly
those (decided 2026-11-27, as for the mail the day before). An article that
names no CVE joins a CVE's item when its
headline tells the story of an article about that CVE: golem.de's and
Bürger-CERT's feeds carry no IDs. An article that lists many CVEs is about
something else than each of them: a headline telling its story makes a story
with it, not a dozen items bigger. Three sites within the window make an
announcement (Bürger-CERT's notes of every product update join, they do not
count); a notice of an authority is one on its own. News never changes a
finding's priority: the board tells people what is being discussed and whether
it concerns them, the findings tell them what to do.
"""

from __future__ import annotations

import re
import uuid
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import Text, any_, bindparam, func, select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.core.access import Viewer, visible_findings, visible_software
from bgk_vuln_radar.models import (
    EpssScore,
    Finding,
    KevEntry,
    NewsArticle,
    NewsArticleCve,
    Site,
    Software,
    Vulnerability,
)
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.models.finding import OPEN_STATUSES
from bgk_vuln_radar.news.stories import (
    BACKGROUND,
    Headline,
    Vocabulary,
    is_advert,
    label,
    link,
    names,
    stories,
    words,
)
from bgk_vuln_radar.schemas.news import NewsArticleOut, NewsFindingsOut, NewsItemOut, NewsOut, NewsSoftwareOut
from bgk_vuln_radar.sources.news import FEEDS_BY_NAME

#: Sites that have to write about a CVE or tell a story before it is an announcement.
ANNOUNCEMENT_SITES = 3
#: Sites that have to tell a story without a CVE before the board shows it: one site's article is its feed.
STORY_SITES = 2
#: An article naming more CVEs than this lists them; it is not about each of them.
MAX_CVES_ABOUT = 3
MAX_ARTICLES_SHOWN = 20
_LIKE_SPECIAL = re.compile(r"[\\%_]")
#: Names of stories looked up in the inventory per request: those of the newest stories. Four weeks of
#: news came to well under half of it when the limit was set (2026-12-03).
MAX_NAMES = 200


@dataclass
class _Cluster:
    kind: str
    cve_id: str | None
    articles: list[NewsArticle] = field(default_factory=list)
    #: Articles that name no CVE and are here for their headline.
    by_title: set[uuid.UUID] = field(default_factory=set)
    #: A story's label, and those of its terms that are names (without case), for the inventory.
    label: list[str] = field(default_factory=list)
    names: list[str] = field(default_factory=list)

    @property
    def feeds(self) -> list[str]:
        """The sites, in the order of their first article."""
        return list(dict.fromkeys(article.feed for article in self.articles))

    @property
    def sites(self) -> int:
        """The sites that count towards an announcement."""
        return sum(1 for feed in self.feeds if feed not in FEEDS_BY_NAME or FEEDS_BY_NAME[feed].counts)


def _when(article: NewsArticle) -> datetime:
    return article.published or article.fetched_at


def _containing(name: str) -> str:
    """The LIKE pattern of the texts that contain ``name``."""
    return "%" + _LIKE_SPECIAL.sub(r"\\\g<0>", name) + "%"


async def _software_named(
    db: AsyncSession, viewer: Viewer, sites: list[uuid.UUID], names: list[str]
) -> dict[str, Counter[uuid.UUID]]:
    """Per name and site, the viewer's software entries with the name as a word of their vendor or product."""
    found: dict[str, Counter[uuid.UUID]] = defaultdict(Counter)
    if not names or not sites:
        return found
    # The database finds the entries that contain a name at all, ``words`` below says where it is a word.
    # LIKE over the names, not one regular expression of them: on 60,000 entries that took 0.5 s for 40
    # names, this takes 0.06 s (measured 2026-12-03).
    called = func.lower(Software.vendor + " " + Software.product)
    containing = bindparam("containing", [_containing(name) for name in names], ARRAY(Text))
    rows = await db.execute(
        select(Software.site_id, Software.vendor, Software.product).where(
            called.like(any_(containing)), visible_software(viewer, sites)
        )
    )
    for site_id, vendor, product in rows:
        carried = words(f"{vendor} {product}")
        for name in names:
            if name in carried:
                found[name][site_id] += 1
    return found


def _names_asked(clusters: Iterable[_Cluster]) -> list[str]:
    """The names to look up in the inventory: each once, those of the newest stories first, at most
    ``MAX_NAMES``. Past the limit the oldest stories go unasked, and with that unshown."""
    newest_first = sorted(
        (cluster for cluster in clusters if cluster.names),
        key=lambda cluster: max(_when(article) for article in cluster.articles),
        reverse=True,
    )
    return list(dict.fromkeys(name for cluster in newest_first for name in cluster.names))[:MAX_NAMES]


def _article_out(article: NewsArticle) -> NewsArticleOut:
    feed = FEEDS_BY_NAME.get(article.feed)
    return NewsArticleOut(
        feed=article.feed,
        site=feed.title if feed else article.feed,
        title=article.title,
        link=article.link,
        published=article.published,
        language=article.language,
        kind=article.kind,
        text_fetched=article.text_fetched,
    )


@dataclass(frozen=True, slots=True)
class Board:
    """The board as one viewer gets it, and the articles behind each of its entries (by the entry's key)."""

    out: NewsOut
    articles: dict[str, list[uuid.UUID]]

    @property
    def announcements(self) -> list[NewsItemOut]:
        return self.out.announcements


async def build(
    db: AsyncSession, viewer: Viewer, hours: int, *, everything: bool, now: datetime | None = None
) -> Board:
    """What the press wrote about in the ``hours`` before ``now``: announcements and mentions, newest first,
    with what ``viewer`` has of each. ``everything``: the viewer sees every site, so "none" means none."""
    now = now or utcnow()
    since = now - timedelta(hours=hours)
    when = func.coalesce(NewsArticle.published, NewsArticle.fetched_at)
    # What the headlines of the last weeks make common and what uncommon.
    vocabulary = Vocabulary(
        (title, at.date())
        for title, at in await db.execute(select(NewsArticle.title, when).where(when >= now - BACKGROUND))
    )
    rows = await db.execute(
        select(NewsArticle, NewsArticleCve.cve_id)
        .outerjoin(NewsArticleCve, NewsArticleCve.article_id == NewsArticle.id)
        .where(when >= since)
        .order_by(when.asc(), NewsArticle.feed.asc())
    )
    articles: dict[uuid.UUID, NewsArticle] = {}
    named: dict[uuid.UUID, list[str]] = defaultdict(list)
    for article, cve_id in rows:
        if is_advert(article.title):
            continue
        articles[article.id] = article
        if cve_id is not None:
            named[article.id].append(cve_id)

    clusters: dict[str, _Cluster] = {}
    for article in articles.values():
        for cve_id in named.get(article.id, ()):
            clusters.setdefault(f"cve:{cve_id}", _Cluster("cve", cve_id)).articles.append(article)
        if article.id not in named and article.kind == "authority":
            clusters[f"notice:{article.id}"] = _Cluster("notice", None, [article])

    # The press articles that name no CVE: with the CVEs of an article about them whose story their headline
    # tells, or else as stories of their own, if two sites tell them. An article that lists many CVEs is a
    # story's member like any other.
    links = link(
        [Headline(a.id, a.feed, a.title, _when(a)) for a in articles.values() if a.kind == "press" or a.id in named],
        vocabulary,
    )
    loose: list[uuid.UUID] = []
    listing: set[uuid.UUID] = set()
    for article in articles.values():
        if article.kind != "press" or article.id in named:
            continue
        linked = [other for other in links.get(article.id, {}) if other in named]
        same_story = sorted({cve for other in linked if len(named[other]) <= MAX_CVES_ABOUT for cve in named[other]})
        for cve_id in same_story:
            clusters[f"cve:{cve_id}"].articles.append(article)
            clusters[f"cve:{cve_id}"].by_title.add(article.id)
        if not same_story:
            loose.append(article.id)
            listing.update(linked)
    for group in stories([*loose, *sorted(listing, key=lambda article_id: _when(articles[article_id]))], links):
        cluster = _Cluster("story", None, [articles[article_id] for article_id in group])
        if cluster.sites < STORY_SITES or all(article.id in listing for article in cluster.articles):
            continue
        titles = [article.title for article in cluster.articles]
        cluster.label, cluster.names = label(titles, vocabulary), names(titles, vocabulary)
        key = f"story:{cluster.label[0].casefold()}" if cluster.label else f"story:{group[0]}"
        while key in clusters:
            key += "+"
        clusters[key] = cluster
    for cluster in clusters.values():
        cluster.articles.sort(key=lambda article: (_when(article), article.feed))

    cve_ids = sorted({c.cve_id for c in clusters.values() if c.cve_id})
    vulns = {v.id: v for v in await db.scalars(select(Vulnerability).where(Vulnerability.id.in_(cve_ids)))}
    kev = set(await db.scalars(select(KevEntry.cve_id).where(KevEntry.cve_id.in_(cve_ids))))
    epss = {
        cve: float(score)
        for cve, score in await db.execute(
            select(EpssScore.cve_id, EpssScore.score).where(EpssScore.cve_id.in_(cve_ids))
        )
    }
    sites = {s.id: s for s in await db.scalars(select(Site).where(Site.archived.is_(False)))}
    # Stories: the viewer's software that carries their names. A story without any is not shown.
    carrying = await _software_named(db, viewer, list(sites), _names_asked(clusters.values()))
    open_by: dict[str, dict[uuid.UUID, int]] = defaultdict(dict)
    if cve_ids and sites:
        counted = await db.execute(
            select(Finding.vuln_id, Finding.site_id, func.count())
            .where(
                Finding.vuln_id.in_(cve_ids),
                Finding.status.in_(OPEN_STATUSES),
                visible_findings(viewer, list(sites)),
            )
            .group_by(Finding.vuln_id, Finding.site_id)
        )
        for cve, site_id, count in counted:
            open_by[cve][site_id] = count

    items: list[NewsItemOut] = []
    for key, cluster in clusters.items():
        told = cluster.articles
        vuln = vulns.get(cluster.cve_id) if cluster.cve_id else None
        authority = any(a.kind == "authority" for a in told)
        # Named after the newest article that names the CVE, or that carries the story's name.
        about = words(cluster.label[0]) if cluster.label else set()
        naming = [a for a in told if a.id not in cluster.by_title and about <= words(a.title)] or told
        title = (vuln.title if vuln and vuln.title else None) or naming[-1].title
        software: Counter[uuid.UUID] = Counter()
        for name in cluster.names:
            software.update(carrying.get(name, {}))
        if cluster.kind == "story" and not any(site_id in sites for site_id in software):
            continue  # nothing of the viewer's carries its name: not theirs to know from the radar
        items.append(
            NewsItemOut(
                key=key,
                kind="cve" if cluster.kind == "cve" else "story" if cluster.kind == "story" else "notice",
                cve_id=cluster.cve_id,
                label=" · ".join(cluster.label) or None,
                title=title,
                cvss_score=vuln.cvss_score if vuln else None,
                cvss_severity=vuln.cvss_severity if vuln else None,
                epss=epss.get(cluster.cve_id) if cluster.cve_id else None,
                kev=cluster.cve_id in kev if cluster.cve_id else False,
                first_seen=_when(told[0]),
                last_seen=_when(told[-1]),
                sites=[FEEDS_BY_NAME[f].title if f in FEEDS_BY_NAME else f for f in cluster.feeds],
                articles=[
                    _article_out(a).model_copy(update={"by_title": a.id in cluster.by_title})
                    for a in reversed(told[-MAX_ARTICLES_SHOWN:])
                ],
                findings=sorted(
                    (
                        NewsFindingsOut(site=sites[site_id].slug, name=sites[site_id].name, open=count)
                        for site_id, count in open_by.get(cluster.cve_id or "", {}).items()
                        if site_id in sites
                    ),
                    key=lambda f: f.name,
                ),
                software=sorted(
                    (
                        NewsSoftwareOut(site=sites[site_id].slug, name=sites[site_id].name, entries=count)
                        for site_id, count in software.items()
                        if site_id in sites
                    ),
                    key=lambda s: s.name,
                ),
                announcement=authority or cluster.sites >= ANNOUNCEMENT_SITES,
            )
        )
    items.sort(key=lambda item: item.last_seen, reverse=True)
    return Board(
        NewsOut(
            hours=hours,
            all_sites=everything,
            announcements=[item for item in items if item.announcement],
            mentions=[item for item in items if not item.announcement],
        ),
        {key: [article.id for article in cluster.articles] for key, cluster in clusters.items()},
    )

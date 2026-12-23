"""The mail about new announcements of the news board, for those who asked for it.

Every hour within the mail hours (weekdays, 07:00 to 18:00 German time unless
set otherwise) the board is asked what it announces that has not been announced
yet: a CVE three sites name, a notice of an authority, a story three sites tell.
What comes up at night or on a weekend waits for the next working morning. Each
reader gets one mail with what is new **for them**:

- the CVEs and the notices, with their own open findings per site;
- a story without a CVE only where software they may see carries its name (a
  breach at a product nobody here runs is on the board, not in the mail).

Readers are the users who switched the mail on, and the shared mailboxes the
admins keep. A mailbox has no rights in any site: its mail names no site and no
count, and a story is in it where any site has the software.

What was announced is remembered whether or not anybody read it, so switching
the mail on brings what comes next, not the last days. An entry is announced
once while it stays on the board; a story is remembered by its articles too,
since its name can change as it grows.
"""

from __future__ import annotations

import asyncio
import smtplib
import uuid
from collections import Counter
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import quote

import structlog
from jinja2 import TemplateError
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.auth.roles import load_site_roles, load_team_roles
from bgk_vuln_radar.core.access import Viewer
from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import AppUser, MailLog, NewsAnnounced, NewsAnnouncedArticle, NewsMailbox
from bgk_vuln_radar.news.board import Board, build
from bgk_vuln_radar.notify.mail import MailNotConfigured, deliver, message, ready
from bgk_vuln_radar.notify.recipients import Recipient
from bgk_vuln_radar.notify.report import LANGUAGES, LOCAL_TIME, Rendered, render_words
from bgk_vuln_radar.schemas.news import NewsItemOut

log = structlog.get_logger(__name__)

#: How far back the board is asked: over a long weekend and its holidays.
LOOKBACK_HOURS = 96
#: An entry announced this long ago may be announced again, if the sites take it up once more.
AGAIN_AFTER = timedelta(days=14)
#: Articles named per entry; the board has the rest.
MAX_ARTICLES = 5
#: CVEs named in the heading of an entry that covers several; the rest are counted.
MAX_NAMED = 4
SATURDAY = 5


class NewsMailFailed(RuntimeError):
    """The relay took none of the mails; nothing was marked as announced, the job's retry tries again."""


def mail_hours(settings: Settings) -> tuple[int, int]:
    start, _, end = settings.news_mail_hours.partition("-")
    return int(start), int(end)


def is_mail_time(now: datetime, settings: Settings) -> bool:
    """Whether ``now`` is within the mail hours of a weekday in German time."""
    local = now.astimezone(LOCAL_TIME)
    start, end = mail_hours(settings)
    return local.weekday() < SATURDAY and start <= local.hour < end


@dataclass(frozen=True, slots=True)
class Everyone:
    """Sees every site: what stands behind a shared mailbox's mail, and what is new at all."""

    def role_in(self, site_id: uuid.UUID) -> str | None:
        return "viewer"

    def teams_in(self, site_id: uuid.UUID) -> Mapping[uuid.UUID, str]:
        return {}


@dataclass(frozen=True, slots=True)
class Member:
    """A user with their roles, as ``api.deps.AuthContext`` has them for a signed-in one."""

    admin: bool
    site_roles: Mapping[uuid.UUID, str] = field(default_factory=dict)
    team_roles: Mapping[uuid.UUID, Mapping[uuid.UUID, str]] = field(default_factory=dict)

    def role_in(self, site_id: uuid.UUID) -> str | None:
        return "owner" if self.admin else self.site_roles.get(site_id)

    def teams_in(self, site_id: uuid.UUID) -> Mapping[uuid.UUID, str]:
        return self.team_roles.get(site_id, {})


@dataclass(frozen=True, slots=True)
class Reader:
    """Who gets the mail: a subscriber with what they may see, or a shared mailbox."""

    recipient: Recipient
    viewer: Viewer
    #: The viewer sees every site: no findings means none anywhere.
    everything: bool
    #: The mail names sites and counts. Not for a shared mailbox, whoever reads that.
    names_sites: bool


async def member(db: AsyncSession, user: AppUser) -> Member:
    return Member(user.is_admin, await load_site_roles(db, user.id), await load_team_roles(db, user.id))


async def readers(db: AsyncSession) -> list[Reader]:
    """The users who switched the news mail on (active, with an address), then the shared mailboxes; each
    address once, a user's own choice before a mailbox's."""
    found: dict[str, Reader] = {}
    users = await db.scalars(
        select(AppUser)
        .where(AppUser.news_mail.is_(True), AppUser.is_active.is_(True), AppUser.email.is_not(None))
        .order_by(AppUser.id)
    )
    for user in users:
        address = (user.email or "").strip()
        if not address:
            continue
        recipient = Recipient(address, user.mail_language if user.mail_language in LANGUAGES else "en")
        found.setdefault(recipient.address.lower(), Reader(recipient, await member(db, user), user.is_admin, True))
    for mailbox in await db.scalars(select(NewsMailbox).order_by(NewsMailbox.id)):
        recipient = Recipient(mailbox.address, mailbox.language)
        found.setdefault(mailbox.address_key, Reader(recipient, Everyone(), True, False))
    return list(found.values())


def for_reader(board: Board, keys: Collection[str]) -> list[NewsItemOut]:
    """Of the new announcements ``keys``, those a reader's mail holds, as their ``board`` shows them: the
    CVEs and the notices, and a story only where software they may see carries its name."""
    return [item for item in board.announcements if item.key in keys and (item.kind != "story" or bool(item.software))]


async def pending(db: AsyncSession, board: Board, now: datetime) -> dict[str, list[uuid.UUID]]:
    """The announcements of ``board`` that have not been announced: each key with its articles."""
    keys = [item.key for item in board.announcements]
    if not keys:
        return {}
    lately = set(
        await db.scalars(
            select(NewsAnnounced.key).where(
                NewsAnnounced.key.in_(keys), NewsAnnounced.announced_at >= now - AGAIN_AFTER
            )
        )
    )
    of_stories = {
        article for item in board.announcements if item.kind == "story" for article in board.articles[item.key]
    }
    told = (
        set(
            await db.scalars(
                select(NewsAnnouncedArticle.article_id).where(NewsAnnouncedArticle.article_id.in_(of_stories))
            )
        )
        if of_stories
        else set()
    )
    return {
        item.key: board.articles[item.key]
        for item in board.announcements
        if item.key not in lately and not (item.kind == "story" and told & set(board.articles[item.key]))
    }


async def mark(db: AsyncSession, board: Board, new: Mapping[str, Sequence[uuid.UUID]], now: datetime) -> None:
    """Remember ``new`` as announced: the keys, and the stories' articles."""
    kinds = {item.key: item.kind for item in board.announcements}
    for key in new:
        statement = pg_insert(NewsAnnounced).values(key=key, announced_at=now)
        await db.execute(
            statement.on_conflict_do_update(index_elements=[NewsAnnounced.key], set_={"announced_at": now})
        )
    articles = sorted({article for key, found in new.items() if kinds.get(key) == "story" for article in found})
    if articles:
        await db.execute(
            pg_insert(NewsAnnouncedArticle)
            .values([{"article_id": article, "announced_at": now} for article in articles])
            .on_conflict_do_nothing(index_elements=[NewsAnnouncedArticle.article_id])
        )


def together(items: Sequence[NewsItemOut], articles: Mapping[str, Sequence[uuid.UUID]]) -> list[list[NewsItemOut]]:
    """The entries of a mail: CVEs that the very same articles name are one entry (an advisory with ten
    CVEs is one piece of news, not ten); everything else stands alone. In the order given; within an entry
    the CVEs the reader has findings of come first, then the higher scores, then the newer IDs."""
    groups: dict[object, list[NewsItemOut]] = {}
    for item in items:
        same = frozenset(articles.get(item.key, ())) if item.kind == "cve" else None
        groups.setdefault(same or item.key, []).append(item)

    def rank(item: NewsItemOut) -> tuple[bool, float, list[int]]:
        numbers = [-int(part) for part in (item.cve_id or "").split("-")[1:] if part.isdigit()]
        return (not item.findings, -(item.cvss_score or 0.0), numbers)

    return [sorted(group, key=rank) for group in groups.values()]


def _inventory(group: Sequence[NewsItemOut], reader: Reader) -> dict[str, Any]:
    """What the mail says the reader has of an entry (the templates word it)."""
    first = group[0]
    if first.kind == "notice":
        return {"kind": "", "sites": []}
    if first.kind == "story":
        if not reader.names_sites:
            return {"kind": "in_inventory", "sites": []}
        return {"kind": "software", "sites": [{"name": s.name, "count": s.entries} for s in first.software]}
    if not reader.names_sites:
        return {"kind": "", "sites": []}
    found: Counter[str] = Counter()
    for item in group:
        for finding in item.findings:
            found[finding.name] += finding.open
    if found:
        return {"kind": "findings", "sites": [{"name": name, "count": found[name]} for name in sorted(found)]}
    return {"kind": "none_anywhere" if reader.everything else "none_yours", "sites": []}


def context(
    groups: Sequence[Sequence[NewsItemOut]], reader: Reader, public_url: str, contact: str = ""
) -> dict[str, Any]:
    """What the templates get (``templates/news.txt.j2`` names it). ``contact``: whom to ask to have the
    mail switched off, if the installation names somebody."""
    entries = []
    for group in groups:
        first = group[0]
        badges = []
        if any(item.kev for item in group):
            badges.append("CISA KEV")
        if scores := [item.cvss_score for item in group if item.cvss_score is not None]:
            badges.append(f"CVSS {max(scores):.1f}")
        if (likely := [item.epss for item in group if item.epss is not None]) and max(likely) >= 0.1:
            badges.append(f"EPSS {max(likely):.0%}")
        named = [item.cve_id for item in group if item.cve_id]
        heading = ", ".join(named[:MAX_NAMED]) + (f" +{len(named) - MAX_NAMED}" if len(named) > MAX_NAMED else "")
        entries.append(
            {
                "kind": first.kind,
                # The CVEs or the story's name; empty for a notice, which the templates name.
                "heading": heading or first.label or "",
                "title": " ".join(first.title.split())[:300],
                "badges": badges,
                "sites": ", ".join(first.sites),
                "articles": [
                    {"site": article.site, "title": " ".join(article.title.split())[:200], "link": article.link}
                    for article in first.articles[:MAX_ARTICLES]
                ],
                "more": max(len(first.articles) - MAX_ARTICLES, 0),
                "lookups": [
                    {"id": cve_id, "link": f"{public_url}/lookup?id={quote(cve_id)}"} for cve_id in named[:MAX_NAMED]
                ],
                "more_ids": max(len(named) - MAX_NAMED, 0),
                "inventory": _inventory(group, reader),
            }
        )
    language = reader.recipient.language if reader.recipient.language in LANGUAGES else "en"
    return {
        "language": language,
        "entries": entries,
        "count": len(entries),
        "first": entries[0] if entries else None,
        "board": f"{public_url}/news",
        "radar_url": public_url,
        "contact": " ".join(contact.split())[:200],
    }


def render(
    items: Sequence[NewsItemOut], articles: Mapping[str, Sequence[uuid.UUID]], reader: Reader, settings: Settings
) -> Rendered:
    """The reader's mail about ``items`` of their board (``articles``: the board's, by entry).

    Raises:
        jinja2.TemplateError: A changed template is broken.
    """
    words = context(together(items, articles), reader, settings.public_url, settings.mail_contact or "")
    return render_words("news", words, settings.mail_templates_dir)


async def preview(
    db: AsyncSession, reader: Reader, settings: Settings, now: datetime, hours: int
) -> tuple[int, Rendered | None]:
    """The mail ``reader`` would get about the announcements of the last ``hours``, as if all were new: how
    many entries, and the mail (None without entries)."""
    board = await build(db, reader.viewer, hours, everything=reader.everything, now=now)
    items = for_reader(board, {item.key for item in board.announcements})
    return len(items), render(items, board.articles, reader, settings) if items else None


async def send_news(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, now: datetime
) -> dict[str, Any]:
    """Mail the announcements that are new to those who asked, and remember them; returns what was done.

    Raises:
        NewsMailFailed: The relay took none of the mails; nothing was marked.
    """
    if not is_mail_time(now, settings):
        return {"status": "quiet"}
    async with sessionmaker() as db:
        board = await build(db, Everyone(), LOOKBACK_HOURS, everything=True, now=now)
        new = await pending(db, board, now)
        to = await readers(db) if new else []
    if not new:
        return {"status": "nothing new"}
    kinds = Counter(item.kind for item in board.announcements if item.key in new)
    if to and ready(settings) is not None:
        return {"status": "no relay", "new": len(new)}  # they wait for it, as long as the board has them

    mails: list[tuple[Reader, Rendered]] = []
    broken: str | None = None
    for reader in to:
        async with sessionmaker() as db:
            theirs = await build(db, reader.viewer, LOOKBACK_HOURS, everything=reader.everything, now=now)
        items = for_reader(theirs, new.keys())
        if not items:
            continue
        try:
            mails.append((reader, render(items, theirs.articles, reader, settings)))
        except TemplateError as exc:  # a changed template that is broken: the log names it
            broken = f"the mail template is broken: {type(exc).__name__}: {exc}"[:1000]
            break

    status, refused, error = "empty", [], broken
    if broken is not None:
        status = "failed"
    elif mails:
        # No transaction stays open while the relay takes its time.
        messages = [
            message(rendered, sender=settings.mail_from or "", to=reader.recipient.address)
            for reader, rendered in mails
        ]
        try:
            outcomes = await asyncio.to_thread(deliver, settings, messages)
        except (MailNotConfigured, smtplib.SMTPException, OSError) as exc:
            status, error = "failed", f"{type(exc).__name__}: {exc}"[:1000]
        else:
            refused = [outcome.recipient for outcome in outcomes if outcome.error]
            error = "; ".join(outcome.error for outcome in outcomes if outcome.error)[:1000] or None
            status = "failed" if len(refused) == len(outcomes) else "partly" if refused else "sent"

    async with sessionmaker() as db:
        if status != "failed":
            await mark(db, board, new, now)
        if to:
            db.add(
                MailLog(
                    kind="news",
                    period_to=now,
                    recipients=[reader.recipient.address for reader, _ in mails],
                    refused=refused,
                    counts=dict(kinds),
                    status=status,
                    error=error,
                )
            )
        await db.commit()
    log.info("mail.news", status=status, new=len(new), mails=len(mails), readers=len(to), error=error)
    if status == "failed":
        raise NewsMailFailed(error or "the news mail could not be sent")
    return {"status": status, "new": len(new), "mails": len(mails)}

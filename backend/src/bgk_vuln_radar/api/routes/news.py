"""The news board over HTTP, and the admins' setup of it: the sites read, and who gets the mail.

What the board shows is worked out in ``news/board.py``, the mail in ``notify/news.py``.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from sqlalchemy import func, select

from bgk_vuln_radar.api.deps import AdminAuth, AppSettings, Auth, DbSession, audit_context
from bgk_vuln_radar.core import audit
from bgk_vuln_radar.models import (
    AppUser,
    IngestError,
    IngestRun,
    MailLog,
    NewsArticle,
    NewsArticleCve,
    NewsMailbox,
)
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.news.board import build
from bgk_vuln_radar.notify.mail import ready
from bgk_vuln_radar.schemas.news import (
    NewsFeedOut,
    NewsMailboxIn,
    NewsMailboxOut,
    NewsMailOut,
    NewsOut,
    NewsSetupOut,
)
from bgk_vuln_radar.sources.news import FEED, FEEDS

router = APIRouter(prefix="/api/news", tags=["news"])

DEFAULT_HOURS = 72
#: The longest period the board shows: four weeks. The articles are kept for good (``models/news.py``).
MAX_DAYS = 28
#: What a feed brought is counted over this long.
FEED_DAYS = 30
MAX_MAILBOXES = 50
MAILS_SHOWN = 20


@router.get("")
async def news(
    auth: Auth, db: DbSession, hours: Annotated[int, Query(ge=1, le=24 * MAX_DAYS)] = DEFAULT_HOURS
) -> NewsOut:
    """What the press wrote about in the last ``hours``: announcements and mentions, newest first."""
    return (await build(db, auth, hours, everything=auth.user.is_admin)).out


def _mailbox(mailbox: NewsMailbox) -> NewsMailboxOut:
    return NewsMailboxOut(id=mailbox.id, address=mailbox.address, language="de" if mailbox.language == "de" else "en")


@router.get("/setup")
async def setup(admin: AdminAuth, db: DbSession, settings: AppSettings) -> NewsSetupOut:
    """The sites the board reads with what each brought, the shared mailboxes of the news mail, and the
    last mails (admins)."""
    del admin
    when = func.coalesce(NewsArticle.published, NewsArticle.fetched_at)
    brought = {
        feed: (articles, read, with_cve, newest)
        for feed, articles, read, with_cve, newest in await db.execute(
            select(
                NewsArticle.feed,
                func.count(NewsArticle.id.distinct()),
                func.count(NewsArticle.id.distinct()).filter(NewsArticle.text_fetched.is_(True)),
                func.count(NewsArticleCve.article_id.distinct()),
                func.max(when),
            )
            .outerjoin(NewsArticleCve, NewsArticleCve.article_id == NewsArticle.id)
            .where(when >= utcnow() - timedelta(days=FEED_DAYS))
            .group_by(NewsArticle.feed)
        )
    }
    last_run = await db.scalar(
        select(IngestRun.id)
        .where(IngestRun.source == FEED, IngestRun.status != "running")
        .order_by(IngestRun.id.desc())
        .limit(1)
    )
    problems: dict[str, str] = {}
    if last_run is not None:
        for name, error in await db.execute(
            select(IngestError.source_id, IngestError.error).where(IngestError.run_id == last_run)
        ):
            problems.setdefault(name or "", error[:300])
    feeds = []
    for feed in FEEDS:
        articles, read, with_cve, newest = brought.get(feed.name, (0, 0, 0, None))
        feeds.append(
            NewsFeedOut(
                name=feed.name,
                title=feed.title,
                language=feed.language,
                kind=feed.kind,
                reads_articles=feed.fetch_articles,
                counts=feed.counts,
                articles=articles,
                read=read,
                with_cve=with_cve,
                newest=newest,
                problem=problems.get(feed.name),
            )
        )
    mailboxes = await db.scalars(select(NewsMailbox).order_by(NewsMailbox.address_key))
    subscribers = await db.scalar(
        select(func.count()).select_from(AppUser).where(AppUser.news_mail.is_(True), AppUser.is_active.is_(True))
    )
    mails = await db.scalars(
        select(MailLog).where(MailLog.kind == "news").order_by(MailLog.created_at.desc()).limit(MAILS_SHOWN)
    )
    return NewsSetupOut(
        feeds=feeds,
        mailboxes=[_mailbox(mailbox) for mailbox in mailboxes],
        subscribers=subscribers or 0,
        hours=settings.news_mail_hours,
        relay=ready(settings) is None,
        mails=[
            NewsMailOut(
                created_at=mail.created_at,
                status=mail.status,
                recipients=len(mail.recipients),
                refused=len(mail.refused),
                counts={kind: int(count) for kind, count in mail.counts.items()},
                error=mail.error,
            )
            for mail in mails
        ],
    )


@router.post("/mailboxes", status_code=status.HTTP_201_CREATED)
async def add_mailbox(body: NewsMailboxIn, request: Request, admin: AdminAuth, db: DbSession) -> NewsMailboxOut:
    """Add a shared mailbox for the mail about new announcements (admins). Its mail names no site."""
    key = body.address.lower()
    if await db.scalar(select(NewsMailbox.id).where(NewsMailbox.address_key == key)) is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "this mailbox is on the list already")
    if (await db.scalar(select(func.count()).select_from(NewsMailbox)) or 0) >= MAX_MAILBOXES:
        raise HTTPException(status.HTTP_409_CONFLICT, f"at most {MAX_MAILBOXES} mailboxes")
    mailbox = NewsMailbox(address=body.address, address_key=key, language=body.language)
    db.add(mailbox)
    await db.flush()
    audit.record(
        db,
        "news.mailbox_add",
        actor=admin.user,
        context=audit_context(request),
        target_type="news_mailbox",
        target_id=str(mailbox.id),
        details={"address": mailbox.address, "language": mailbox.language},
    )
    await db.commit()
    return _mailbox(mailbox)


@router.delete("/mailboxes/{mailbox_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_mailbox(mailbox_id: int, request: Request, admin: AdminAuth, db: DbSession) -> Response:
    """Take a shared mailbox off the list (admins)."""
    mailbox = await db.get(NewsMailbox, mailbox_id)
    if mailbox is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such mailbox")
    audit.record(
        db,
        "news.mailbox_remove",
        actor=admin.user,
        context=audit_context(request),
        target_type="news_mailbox",
        target_id=str(mailbox.id),
        details={"address": mailbox.address},
    )
    await db.delete(mailbox)
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)

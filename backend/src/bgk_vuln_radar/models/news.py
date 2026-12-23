"""Security news: articles of the IT security press and notices of authorities that name CVEs.

Of an article only feed, guid, title, link, date and the CVE IDs it names are
kept, never its text (``sources/news.py``). The board (``api/routes/news.py``)
clusters the articles by CVE: three sites within three days make an
announcement, a notice of an authority (BSI BITS) makes one on its own.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, Identity, Index, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from bgk_vuln_radar.models.base import Base, new_id, utcnow

#: ``press``: a news site; ``authority``: BSI's notices, an announcement on their own.
FEED_KINDS = ("press", "authority")


class NewsArticle(Base):
    __tablename__ = "news_article"
    __table_args__ = (
        UniqueConstraint("feed", "guid", name="uq_news_article_feed_guid"),
        Index("ix_news_article_published", "published"),
        CheckConstraint(f"kind IN {FEED_KINDS!r}", name="kind"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    #: The feed's name in ``sources/news.py`` (``heise``, ``bsi_bits``, ...).
    feed: Mapped[str] = mapped_column(String(40))
    guid: Mapped[str] = mapped_column(String(500))
    title: Mapped[str] = mapped_column(Text, default="")
    #: HTTPS, on one of the feed's hosts; empty otherwise.
    link: Mapped[str] = mapped_column(Text, default="")
    published: Mapped[datetime | None]
    fetched_at: Mapped[datetime] = mapped_column(default=utcnow)
    language: Mapped[str] = mapped_column(String(2), default="en")
    kind: Mapped[str] = mapped_column(String(16), default="press")
    #: The CVE IDs came from the article itself (the feed carried only a teaser).
    text_fetched: Mapped[bool] = mapped_column(default=False)


class NewsArticleCve(Base):
    """A CVE an article names."""

    __tablename__ = "news_article_cve"
    __table_args__ = (Index("ix_news_article_cve_cve_id", "cve_id"),)

    article_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("news_article.id", ondelete="CASCADE"), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)


class NewsMailbox(Base):
    """A shared mailbox that gets the mail about new announcements; the admins keep the list."""

    __tablename__ = "news_mailbox"
    __table_args__ = (CheckConstraint("language IN ('en', 'de')", name="language"),)

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    #: Stored as entered; each address once, whatever its case (``address_key``).
    address: Mapped[str] = mapped_column(String(320))
    address_key: Mapped[str] = mapped_column(String(320), unique=True)
    language: Mapped[str] = mapped_column(String(2), default="en", server_default="en")
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class NewsAnnounced(Base):
    """An entry of the board the mail has announced (``cve:…``, ``notice:…``, ``story:…``), and when: it is
    not announced again while it stays on the board."""

    __tablename__ = "news_announced"

    key: Mapped[str] = mapped_column(String(200), primary_key=True)
    announced_at: Mapped[datetime] = mapped_column(default=utcnow)


class NewsAnnouncedArticle(Base):
    """An article of a story that was announced: a story has no ID, and its name may change as it grows,
    so its articles say that it has been told."""

    __tablename__ = "news_announced_article"

    article_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("news_article.id", ondelete="CASCADE"), primary_key=True)
    announced_at: Mapped[datetime] = mapped_column(default=utcnow)

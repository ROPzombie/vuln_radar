"""E-mail and Teams: who asked for the digest and the P1 mails, and what was sent.

Nobody gets mail without asking: a user subscribes for a site or a team they
belong to, to their own address (``MailSubscription``), and a site's owners may
add shared mailboxes for the site or a team (``Site.mailboxes``,
``Team.mailboxes``). What a mail reports comes from ``finding_event``. The
Teams channel is asked for by whoever gave the radar its webhook
(``notify/teams.py``); its posts are logged in ``TeamsPost``.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, Identity, Index, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from bgk_vuln_radar.models.base import Base, utcnow

#: ``digest``: the weekday digest; ``alert``: a mail about new P1 findings; ``test``: a test of the relay;
#: ``news``: new announcements of the news board, to those who asked (no site: ``site_id`` is null).
MAIL_KINDS = ("digest", "alert", "test", "news")
#: ``empty``: nothing new, no mail; ``partly``: the relay refused some recipients.
MAIL_STATUSES = ("sent", "partly", "failed", "empty")
#: The languages of the mails, chosen per user and per site's or team's shared mailboxes.
MAIL_LANGUAGES = ("en", "de")
#: Teams cards: ``digest``, ``alert`` (new P1 findings), ``test``.
TEAMS_KINDS = ("digest", "alert", "test")
TEAMS_STATUSES = ("sent", "failed", "empty")


class MailSubscription(Base):
    """A user's wish for the mails of a site, or of one of its teams."""

    __tablename__ = "mail_subscription"
    __table_args__ = (UniqueConstraint("user_id", "site_id", "team_id", postgresql_nulls_not_distinct=True),)

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id", ondelete="CASCADE"))
    site_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("site.id", ondelete="CASCADE"), index=True)
    #: None: the whole site (for those with a role in it); else the team's software.
    team_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("team.id", ondelete="CASCADE"))
    digest: Mapped[bool] = mapped_column(default=True)
    alerts: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class MailLog(Base):
    """One digest, P1 mail or test mail: what it covered, to whom, and how sending went."""

    __tablename__ = "mail_log"
    __table_args__ = (
        CheckConstraint(f"kind IN {MAIL_KINDS!r}", name="kind"),
        CheckConstraint(f"status IN {MAIL_STATUSES!r}", name="status"),
        Index("ix_mail_log_scope", "site_id", "team_id", "kind", "created_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    site_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("site.id", ondelete="CASCADE"))
    team_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("team.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(16))
    #: The news covered: events after ``period_from`` up to ``period_to``.
    period_from: Mapped[datetime | None]
    period_to: Mapped[datetime]
    recipients: Mapped[list[str]] = mapped_column(ARRAY(String(320)), default=list)
    #: Recipients the relay refused while it accepted others.
    refused: Mapped[list[str]] = mapped_column(ARRAY(String(320)), default=list)
    #: Findings reported, by priority (``P1``…``P4``), and ``resolved``.
    counts: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    status: Mapped[str] = mapped_column(String(16))
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class TeamsPost(Base):
    """One card posted to the Teams channel (or not): what it covered, and how posting went."""

    __tablename__ = "teams_post"
    __table_args__ = (
        CheckConstraint(f"kind IN {TEAMS_KINDS!r}", name="kind"),
        CheckConstraint(f"status IN {TEAMS_STATUSES!r}", name="status"),
        Index("ix_teams_post_site", "site_id", "kind", "created_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    #: None for a test card.
    site_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("site.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(16))
    #: The news covered: events after ``period_from`` up to ``period_to``.
    period_from: Mapped[datetime | None]
    period_to: Mapped[datetime]
    #: Findings reported, by priority (``P1``…``P4``), and ``resolved``.
    counts: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    status: Mapped[str] = mapped_column(String(16))
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

"""E-mail bodies: a user's own choice, the digest preview, and the log."""

from __future__ import annotations

from datetime import datetime

from bgk_vuln_radar.schemas.common import MailLanguage, RequestModel, ResponseModel, Slug


class MailScopeOut(ResponseModel):
    """A site, or one of its teams, and whether the caller wants its mails."""

    site: str
    site_name: str
    #: None: the whole site.
    team: str | None
    team_name: str | None
    digest: bool
    alerts: bool


class MailSettingsOut(ResponseModel):
    #: Where the caller's mail goes; without an address none reaches them.
    email: str | None
    #: Whether the radar can send mail: a relay is configured.
    relay: bool
    #: The language of the caller's mails.
    language: MailLanguage
    #: Every site and team the caller may get mail for, with their choice.
    scopes: list[MailScopeOut]
    #: The mail about new announcements of the News page: wanted or not.
    news: bool = False
    #: When that mail goes out, weekdays in German time: ``7-18`` is from 07:00 up to 18:00.
    news_hours: str = "7-18"


class MailChoice(RequestModel):
    site: Slug
    #: None: the whole site (for those with a role in it).
    team: Slug | None = None
    #: The weekday digest.
    digest: bool
    #: Mails about new P1 findings.
    alerts: bool


class MailLanguageChoice(RequestModel):
    language: MailLanguage


class NewsMailChoice(RequestModel):
    #: The mail about new announcements of the News page, to the caller's address.
    news: bool


class MailPreviewOut(ResponseModel):
    """The digest as it would go out now."""

    subject: str
    #: The text version; the HTML version holds the same.
    text: str
    #: Findings with news; 0: no mail would go out.
    news: int
    period_from: datetime | None
    period_to: datetime


class MailLogOut(ResponseModel):
    id: int
    #: The team's slug; None: the whole site.
    team: str | None
    kind: str
    period_from: datetime | None
    period_to: datetime
    recipients: list[str]
    refused: list[str]
    counts: dict[str, int]
    status: str
    error: str | None
    created_at: datetime

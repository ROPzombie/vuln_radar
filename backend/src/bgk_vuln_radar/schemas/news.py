"""The news board: what the IT security press and BSI's notices say about CVEs, and whether it concerns us."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import Field

from bgk_vuln_radar.schemas.common import MailAddress, MailLanguage, RequestModel, ResponseModel


class NewsArticleOut(ResponseModel):
    feed: str
    #: The feed's title ("heise Security").
    site: str
    title: str
    #: HTTPS on the site's own host, or empty.
    link: str
    published: datetime | None
    language: str
    kind: str
    #: The CVE IDs came from the article itself, not from the feed's text.
    text_fetched: bool
    #: The article names no CVE itself: it is here because its headline tells the same story.
    by_title: bool = False


class NewsFindingsOut(ResponseModel):
    """The caller's open findings of the CVE in one site."""

    site: str
    name: str
    open: int


class NewsSoftwareOut(ResponseModel):
    """Software in one of the caller's sites that carries a story's name."""

    site: str
    name: str
    entries: int


class NewsItemOut(ResponseModel):
    """A CVE the press writes about, a notice of an authority without a CVE, or a story without one that
    two sites or more tell and that software of the caller carries the name of."""

    key: str
    kind: Literal["cve", "notice", "story"]
    cve_id: str | None
    #: A story's name or names, as the headlines write them ("1Password").
    label: str | None = None
    title: str
    cvss_score: float | None
    cvss_severity: str | None
    epss: float | None
    kev: bool
    first_seen: datetime
    last_seen: datetime
    #: The feeds' titles, in the order of their first mention.
    sites: list[str]
    articles: list[NewsArticleOut]
    findings: list[NewsFindingsOut]
    #: A story: the caller's software with the story's name in its vendor or product (never empty for one).
    software: list[NewsSoftwareOut] = Field(default_factory=list)
    #: Three sites, or a notice of an authority.
    announcement: bool


class NewsOut(ResponseModel):
    hours: int
    #: The caller sees every site: "not in any inventory" means what it says.
    all_sites: bool
    announcements: list[NewsItemOut]
    mentions: list[NewsItemOut]


class NewsFeedOut(ResponseModel):
    """A site the board reads, and what its feed brought in the last thirty days."""

    name: str
    title: str
    language: str
    kind: str
    #: Its articles are read for the CVE IDs (the feed carries teasers).
    reads_articles: bool
    #: It counts as a site telling a story (Bürger-CERT's notes join, they do not count).
    counts: bool
    articles: int
    read: int
    with_cve: int
    newest: datetime | None
    #: What the last run could not do with this feed, if anything.
    problem: str | None


class NewsMailboxOut(ResponseModel):
    id: int
    address: str
    language: MailLanguage


class NewsMailboxIn(RequestModel):
    address: MailAddress
    language: MailLanguage = "en"


class NewsMailOut(ResponseModel):
    """One hour's mail about new announcements."""

    created_at: datetime
    status: str
    recipients: int
    refused: int
    #: New announcements by kind (``cve``, ``notice``, ``story``).
    counts: dict[str, int]
    error: str | None


class NewsSetupOut(ResponseModel):
    """The admins' view of the news: the sites read, and who gets the mail."""

    feeds: list[NewsFeedOut]
    #: Shared mailboxes for the mail about new announcements.
    mailboxes: list[NewsMailboxOut]
    #: Users who switched that mail on.
    subscribers: int
    #: Weekdays in German time, ``7-18``: from 07:00 up to 18:00.
    hours: str
    #: Whether the radar can send mail at all.
    relay: bool
    mails: list[NewsMailOut]

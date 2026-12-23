"""The mail about new announcements of the news board: who gets it, what is in it for them, and when."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from email.message import EmailMessage

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import (
    AppUser,
    AuditLog,
    MailLog,
    NewsAnnounced,
    NewsAnnouncedArticle,
    NewsMailbox,
    Site,
    SiteMember,
    Team,
    TeamMember,
)
from bgk_vuln_radar.notify import mail, news
from bgk_vuln_radar.notify.news import NewsMailFailed, send_news
from bgk_vuln_radar.notify.recipients import Recipient
from fake_smtp import FakeRelay
from findings_scenario import cve, two_teams
from matching_scenario import add_software
from news_scenario import ORDINARY, tell

from conftest import login, sign_in_as

pytestmark = pytest.mark.db


@pytest.fixture
def relay(monkeypatch: pytest.MonkeyPatch) -> FakeRelay:
    fake = FakeRelay()
    monkeypatch.setattr(mail.smtplib, "SMTP", fake.client())
    return fake


@pytest.fixture
def mailing(settings: Settings) -> Settings:
    return settings.model_copy(update={"smtp_host": "relay.test", "mail_from": "Radar <radar@example.org>"})


@pytest.fixture
def by_day(monkeypatch: pytest.MonkeyPatch) -> dict[str, bool]:
    """The mail hours, whatever the clock says while the tests run: ``by_day["open"] = False`` closes them."""
    state = {"open": True}
    monkeypatch.setattr(news, "is_mail_time", lambda now, settings: state["open"])
    return state


async def reader(
    sessionmaker: async_sessionmaker[AsyncSession],
    name: str,
    *,
    email: str | None = "",
    language: str = "en",
    wants: bool = True,
    active: bool = True,
    admin: bool = False,
    site: str | None = None,
    team: str | None = None,
) -> None:
    """A user who switched the news mail on (or not), with a role in a site or a team (``site/team``)."""
    async with sessionmaker() as db:
        user = AppUser(
            auth_source="oidc",
            issuer="https://idp.test",
            subject=name,
            display_name=name.title(),
            email=f"{name}@example.org" if email == "" else email,
            mail_language=language,
            news_mail=wants,
            is_active=active,
            is_admin=admin,
        )
        db.add(user)
        await db.flush()
        if site:
            site_id = await db.scalar(select(Site.id).where(Site.slug == site))
            db.add(SiteMember(site_id=site_id, user_id=user.id, source="manual", role="analyst"))
        if team:
            site_slug, team_slug = team.split("/")
            team_id = await db.scalar(
                select(Team.id)
                .join(Site, Site.id == Team.site_id)
                .where(Site.slug == site_slug, Team.slug == team_slug)
            )
            db.add(TeamMember(team_id=team_id, user_id=user.id, source="manual", role="analyst"))
        await db.commit()


def text_to(relay: FakeRelay, address: str) -> str:
    (found,) = [message for message in relay.messages if message["To"] == address]
    return str(found.get_body(("plain",)).get_content())  # type: ignore[union-attr]


def subject_to(relay: FakeRelay, address: str) -> str:
    (found,) = [message for message in relay.messages if message["To"] == address]
    return str(found["Subject"])


#: A CVE three sites name (BGA has a finding of it on the Linux team's Widget), a notice of BSI, a story about
#: Zetaware9 (BGA has software of that name, of no team) and one about Blorbix7, which nobody has.
BOARD = [
    *ORDINARY,
    ("heise", "Quuxgate8: Angreifer attackieren Firewalls", 9, ["CVE-2025-1001"]),
    ("bleeping", "Quuxgate8 flaw exploited in attacks", 8, ["CVE-2025-1001"]),
    ("thn", "Quuxgate8 Firewalls Under Attack", 7, ["CVE-2025-1001"]),
    ("bsi_bits", "Version 1.0: Frobnix - Kritische Schwachstelle bedroht Webserver", 6, []),
    ("heise", "Zetaware9: Kundendaten entfleucht", 5, []),
    ("golem", "Hacker bei Zetaware9 eingedrungen", 4, []),
    ("register", "Hackers help themselves to Zetaware9's source code", 3, []),
    ("heise", "Blorbix7 gehackt", 5, []),
    ("bleeping", "Blorbix7 breached", 4, []),
    ("register", "Blorbix7 says sorry", 3, []),
]


async def board(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    await cve(sessionmaker, "CVE-2025-3001", "Zetaware9", "2.0", 7.5)
    found = await two_teams(sessionmaker)
    await add_software(sessionmaker, found["site"], [("Zeta GmbH", "Zetaware9 Client", "8.1", "Windows 11")])
    await tell(sessionmaker, BOARD)


async def test_each_reader_gets_what_is_new_for_them_once(
    sessionmaker: async_sessionmaker[AsyncSession], mailing: Settings, relay: FakeRelay, by_day: dict[str, bool]
) -> None:
    await board(sessionmaker)
    await reader(sessionmaker, "anna", site="bga", language="de")  # sees the whole site
    await reader(sessionmaker, "tom", team="bga/windows")  # sees the Windows team's Gadget only
    await reader(sessionmaker, "eve", site="bga", wants=False)  # never asked
    await reader(sessionmaker, "gone", site="bga", active=False)
    await reader(sessionmaker, "nobody", site="bga", email=None)
    async with sessionmaker() as db:
        db.add(NewsMailbox(address="SOC@example.org", address_key="soc@example.org", language="en"))
        await db.commit()

    now = datetime.now(UTC)
    done = await send_news(sessionmaker, mailing, now)
    assert done == {"status": "sent", "new": 3, "mails": 3}  # the story nobody's software names is none
    assert sorted(relay.to()) == ["SOC@example.org", "anna@example.org", "tom@example.org"]

    # Anna, in German: the CVE with her site's finding, the notice, and the story whose name her site's
    # software carries. Not the story about a product nobody has.
    hers = text_to(relay, "anna@example.org")
    assert subject_to(relay, "anna@example.org").startswith("Sicherheitsnachrichten: ")
    assert "3 neue Meldungen" in hers
    assert "CVE-2025-1001" in hers and "BGA: 1 offener Befund" in hers
    assert "BSI-Mitteilung" in hers and "Frobnix" in hers
    assert "Zetaware9" in hers and "BGA: 1 Softwareeintrag mit diesem Namen" in hers
    assert "Blorbix7" not in hers
    assert "https://radar.test/lookup?id=CVE-2025-1001" in hers and "https://radar.test/news" in hers
    # The last line: why the mail came, and (no contact is set) where she switches it off herself.
    assert (
        "weil im Vulnerability-Radar (https://radar.test) die Sicherheitsnachrichten für Sie abonniert wurden." in hers
    )
    assert "im Kontomenü unter „E-mail notifications“ abschalten" in hers

    # Tom sees neither the Linux team's Widget nor the software of no team: no finding, and no story.
    his = text_to(relay, "tom@example.org")
    assert "2 new announcements" in his and "CVE-2025-1001" in his and "None in your sites." in his
    assert "Zetaware9" not in his and "BGA" not in his

    # The shared mailbox: no site and no count; the story, because some site has the software.
    shared = text_to(relay, "SOC@example.org")
    assert "3 new announcements" in shared and "CVE-2025-1001" in shared
    assert "Zetaware9" in shared and "Software with this name is in our inventory." in shared
    assert "BGA" not in shared and "Not in any inventory" not in shared and "Blorbix7" not in shared

    async with sessionmaker() as db:
        (logged,) = list(await db.scalars(select(MailLog).where(MailLog.kind == "news")))
        announced = set(await db.scalars(select(NewsAnnounced.key)))
        told = await db.scalar(select(func.count()).select_from(NewsAnnouncedArticle))
    assert (logged.status, logged.site_id, logged.counts) == ("sent", None, {"cve": 1, "notice": 1, "story": 1})
    assert sorted(logged.recipients) == ["SOC@example.org", "anna@example.org", "tom@example.org"]
    assert {key.split(":")[0] for key in announced} == {"cve", "notice", "story"} and len(announced) == 3
    assert told == 3  # the story's articles: a story is remembered by them too

    # The next hour: nothing new, no mail. Then a fourth site takes the CVE up: still the same announcement.
    relay.messages.clear()
    assert await send_news(sessionmaker, mailing, now) == {"status": "nothing new"}
    await tell(sessionmaker, [("register", "Quuxgate8 patch is out", 1, ["CVE-2025-1001"])])
    assert await send_news(sessionmaker, mailing, datetime.now(UTC)) == {"status": "nothing new"}
    # A CVE that becomes an announcement now is mailed alone; a story that grows is not told again.
    await tell(
        sessionmaker,
        [
            ("heise", "Frobnix: Exploit im Umlauf", 1, ["CVE-2025-1002"]),
            ("bleeping", "Frobnix exploit released", 1, ["CVE-2025-1002"]),
            ("thn", "Frobnix Exploit Released", 1, ["CVE-2025-1002"]),
            ("thn", "Zetaware9 Confirms Breach", 1, []),
        ],
    )
    assert (await send_news(sessionmaker, mailing, datetime.now(UTC)))["new"] == 1
    assert "1 neue" not in text_to(relay, "anna@example.org") and "Eine neue Meldung" in text_to(
        relay, "anna@example.org"
    )
    assert "CVE-2025-1002" in text_to(relay, "tom@example.org") and "CVE-2025-1001" not in text_to(
        relay, "tom@example.org"
    )


async def test_what_comes_up_outside_the_mail_hours_waits_for_them(
    sessionmaker: async_sessionmaker[AsyncSession], mailing: Settings, relay: FakeRelay, by_day: dict[str, bool]
) -> None:
    await board(sessionmaker)
    await reader(sessionmaker, "anna", site="bga")
    by_day["open"] = False
    assert await send_news(sessionmaker, mailing, datetime.now(UTC)) == {"status": "quiet"}
    async with sessionmaker() as db:
        assert await db.scalar(select(func.count()).select_from(NewsAnnounced)) == 0
    assert relay.messages == []
    by_day["open"] = True
    assert (await send_news(sessionmaker, mailing, datetime.now(UTC)))["status"] == "sent"
    assert "3 new announcements" in text_to(relay, "anna@example.org")


async def test_nobody_is_told_what_was_announced_before_they_asked(
    sessionmaker: async_sessionmaker[AsyncSession], mailing: Settings, relay: FakeRelay, by_day: dict[str, bool]
) -> None:
    """Without readers the announcements are remembered all the same: switching the mail on brings what
    comes next, not the last days."""
    await board(sessionmaker)
    assert await send_news(sessionmaker, mailing, datetime.now(UTC)) == {"status": "empty", "new": 3, "mails": 0}
    async with sessionmaker() as db:
        assert await db.scalar(select(func.count()).select_from(MailLog)) == 0  # nobody to mail: nothing to log
    await reader(sessionmaker, "anna", site="bga")
    assert await send_news(sessionmaker, mailing, datetime.now(UTC)) == {"status": "nothing new"}
    assert relay.messages == []


async def test_a_relay_that_is_down_or_missing_loses_nothing(
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
    mailing: Settings,
    relay: FakeRelay,
    by_day: dict[str, bool],
) -> None:
    await board(sessionmaker)
    await reader(sessionmaker, "anna", site="bga")
    await reader(sessionmaker, "bert", site="bga")
    # No relay configured: the announcements wait for it.
    assert await send_news(sessionmaker, settings, datetime.now(UTC)) == {"status": "no relay", "new": 3}
    relay.down = True
    with pytest.raises(NewsMailFailed):
        await send_news(sessionmaker, mailing, datetime.now(UTC))
    async with sessionmaker() as db:
        assert await db.scalar(select(func.count()).select_from(NewsAnnounced)) == 0
        assert [entry.status for entry in await db.scalars(select(MailLog))] == ["failed"]
    # Back up, and it refuses one of the two: the other has it, and it is not sent again.
    relay.down, relay.refuse = False, {"bert@example.org"}
    assert (await send_news(sessionmaker, mailing, datetime.now(UTC)))["status"] == "partly"
    assert relay.to() == ["anna@example.org"]
    async with sessionmaker() as db:
        assert await db.scalar(select(func.count()).select_from(NewsAnnounced)) == 3
        latest = await db.scalar(select(MailLog).order_by(MailLog.id.desc()).limit(1))
    assert latest is not None and latest.refused == ["bert@example.org"]


async def test_the_last_line_names_whom_to_ask(
    sessionmaker: async_sessionmaker[AsyncSession], mailing: Settings, by_day: dict[str, bool]
) -> None:
    """With ``MAIL_CONTACT`` set, the mail says whom to turn to instead of where to click."""
    await board(sessionmaker)
    asked = mailing.model_copy(update={"mail_contact": "Radar <radar-team@example.org>"})
    for language, line in (
        ("de", "Falls Sie diese abschalten möchten, wenden Sie sich bitte an: Radar <radar-team@example.org>."),
        ("en", "To have them switched off, please contact: Radar <radar-team@example.org>."),
    ):
        box = news.Reader(Recipient("box@example.org", language), news.Everyone(), True, False)
        async with sessionmaker() as db:
            count, mail = await news.preview(db, box, asked, datetime.now(UTC), 24)
        assert count == 3 and mail is not None
        assert line in mail.text and "Kontomenü" not in mail.text and "account menu" not in mail.text
        assert "(https://radar.test)" in mail.text
        assert "Radar &lt;radar-team@example.org&gt;" in mail.html  # text, also in the HTML part


async def test_cves_the_same_articles_name_are_one_entry(
    sessionmaker: async_sessionmaker[AsyncSession], mailing: Settings, relay: FakeRelay, by_day: dict[str, bool]
) -> None:
    """An advisory with several CVEs is one piece of news."""
    await two_teams(sessionmaker)
    batch = ["CVE-2025-1001", "CVE-2025-1002", "CVE-2020-0001", "CVE-2020-0002", "CVE-2020-0003"]
    await tell(
        sessionmaker,
        [
            *ORDINARY,
            ("heise", "Attacken auf Quuxgate8 und Blorbix7", 3, batch),
            ("thn", "Hackers Exploit Five Vulnerabilities", 2, batch),
            ("cisa", "CISA Adds Five Known Exploited Vulnerabilities to Catalog", 1, batch),
        ],
    )
    await reader(sessionmaker, "anna", site="bga")
    assert (await send_news(sessionmaker, mailing, datetime.now(UTC)))["new"] == 5
    message: EmailMessage = relay.messages[0]
    text = text_to(relay, "anna@example.org")
    assert "A new announcement" in text
    # The two the site has findings of first (the higher score before the lower), then the newer IDs.
    assert "CVE-2025-1001, CVE-2025-1002, CVE-2020-0003, CVE-2020-0002 +1" in text
    assert "BGA: 2 open findings" in text  # of the two CVEs the site has, together
    assert text.count("- CISA advisories: CISA Adds Five") == 1 and text.count("Lookup CVE-") == 4
    assert str(message["Subject"]).startswith("Security news: CVE-2025-1001, CVE-2025-1002, ")


async def test_the_switch_the_preview_and_the_admins_setup(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    await board(sessionmaker)
    csrf = await sign_in_as(client, sessionmaker, settings, name="anna", site_roles={"bga": "analyst"})
    headers = {"X-CSRF-Token": csrf}
    mine = (await client.get("/api/me/mail")).json()
    assert (mine["news"], mine["news_hours"]) == (False, "7-18")  # off unless switched on
    switched = await client.put("/api/me/mail/news", json={"news": True}, headers=headers)
    assert switched.status_code == 200 and switched.json()["news"] is True
    async with sessionmaker() as db:
        assert await db.scalar(select(AppUser.news_mail).where(AppUser.subject == "anna")) is True
        assert await db.scalar(select(AuditLog.details).where(AuditLog.action == "mail.news")) == {"news": True}

    # What the mail would say about today's announcements, were they all new: with her site's inventory.
    preview = (await client.get("/api/me/mail/news/preview", params={"hours": 24})).json()
    assert preview["news"] == 3 and preview["subject"].startswith("Security news: ")
    assert "BGA: 1 open finding" in preview["text"] and "Zetaware9" in preview["text"]
    assert "Blorbix7" not in preview["text"]
    assert (await client.get("/api/me/mail/news/preview", params={"hours": 1})).json()["news"] == 0

    # The setup is the admins'.
    assert (await client.get("/api/news/setup")).status_code == 403
    assert (await client.post("/api/news/mailboxes", json={"address": "a@b.de"}, headers=headers)).status_code == 403
    await login(client, await make_admin())  # type: ignore[misc]
    session = (await client.get("/api/session")).json()
    headers = {"X-CSRF-Token": session["csrf_token"]}
    added = await client.post(
        "/api/news/mailboxes", json={"address": "SOC@example.org", "language": "de"}, headers=headers
    )
    assert added.status_code == 201 and added.json()["language"] == "de"
    again = await client.post("/api/news/mailboxes", json={"address": "soc@EXAMPLE.org"}, headers=headers)
    assert again.status_code == 409
    assert (
        await client.post("/api/news/mailboxes", json={"address": "not an address"}, headers=headers)
    ).status_code == 422

    setup = (await client.get("/api/news/setup")).json()
    assert [box["address"] for box in setup["mailboxes"]] == ["SOC@example.org"]
    assert (setup["subscribers"], setup["hours"], setup["relay"], setup["mails"]) == (1, "7-18", False, [])
    feeds = {feed["name"]: feed for feed in setup["feeds"]}
    assert len(feeds) == 9 and feeds["buerger_cert"]["counts"] is False and feeds["golem"]["reads_articles"] is False
    assert (feeds["heise"]["articles"], feeds["heise"]["with_cve"]) == (3, 1)
    assert (feeds["cisa"]["articles"], feeds["cisa"]["newest"], feeds["cisa"]["problem"]) == (0, None, None)

    removed = await client.delete(f"/api/news/mailboxes/{added.json()['id']}", headers=headers)
    assert removed.status_code == 204
    assert (await client.delete(f"/api/news/mailboxes/{added.json()['id']}", headers=headers)).status_code == 404
    async with sessionmaker() as db:
        actions = set(await db.scalars(select(AuditLog.action).where(AuditLog.action.like("news.%"))))
    assert actions == {"news.mailbox_add", "news.mailbox_remove"}

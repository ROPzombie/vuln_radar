"""Teams cards against the database: P1 cards per site, the digest since the last one, and the log."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.matching.engine import match_site
from bgk_vuln_radar.models import FindingEvent, KevEntry, TeamsPost
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.notify import send, teams
from bgk_vuln_radar.notify.teams import TeamsFailed
from findings_scenario import two_teams

pytestmark = pytest.mark.db

WEBHOOK = "https://prod-7.westeurope.logic.azure.com/workflows/abc/triggers/manual/paths/invoke?sig=secret"


class FakeChannel:
    """A Teams workflow's webhook: takes cards (202), or fails with ``status``."""

    def __init__(self) -> None:
        self.cards: list[dict[str, Any]] = []
        self.status = 202

    def handler(self, request: httpx.Request) -> httpx.Response:
        assert str(request.url) == WEBHOOK
        if self.status != 202:
            return httpx.Response(self.status, text="Workflow not found")
        self.cards.append(json.loads(request.content))
        return httpx.Response(202)

    def titles(self) -> list[str]:
        return [c["attachments"][0]["content"]["body"][0]["text"] for c in self.cards]


async def posts(sessionmaker: async_sessionmaker[AsyncSession]) -> list[tuple[str, str]]:
    async with sessionmaker() as db:
        return [(p.kind, p.status) for p in await db.scalars(select(TeamsPost).order_by(TeamsPost.id))]


async def test_p1_cards_per_site_once_and_only_with_a_webhook(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    found = await two_teams(sessionmaker)
    async with sessionmaker() as db:  # news: Widget's CVE goes into KEV
        db.add(KevEntry(cve_id="CVE-2025-1001", date_added=utcnow().date()))
        await db.commit()
    await match_site(sessionmaker, found["site"])
    channel = FakeChannel()
    now = utcnow()
    async with httpx.AsyncClient(transport=httpx.MockTransport(channel.handler)) as http:
        # No webhook: nothing posted, nothing marked.
        assert await teams.send_alerts(sessionmaker, settings, http, now) == 0
        async with sessionmaker() as db:
            (event,) = await db.scalars(select(FindingEvent))
        assert (event.priority, event.posted_at) == ("P1", None)

        with_hook = settings.model_copy(update={"teams_webhook": SecretStr(WEBHOOK)})
        assert await teams.send_alerts(sessionmaker, with_hook, http, now) == 1
        assert channel.titles() == ["BGA: 1 new P1 finding"]
        texts = [b["text"] for b in channel.cards[0]["attachments"][0]["content"]["body"]]
        assert any("**Widget 1.0 (Ubuntu Linux 24.04)**" in t and "update to 2.0" in t for t in texts)
        assert any("[CVE-2025-1001](" in t and "in CISA KEV" in t for t in texts)
        async with sessionmaker() as db:
            (event,) = await db.scalars(select(FindingEvent))
        assert event.posted_at is not None  # Teams took it; the mails have their own mark (``alerted_at``)
        assert await teams.send_alerts(sessionmaker, with_hook, http, now) == 0  # posted already
        assert await posts(sessionmaker) == [("alert", "sent")]

        # The webhook fails: the event stays unmarked, the job retries.
        async with sessionmaker() as db:
            db.add(KevEntry(cve_id="CVE-2025-2001", date_added=utcnow().date()))
            await db.commit()
        await match_site(sessionmaker, found["site"])
        channel.status = 404
        with pytest.raises(TeamsFailed, match="P1 cards of 1 sites"):
            await teams.send_alerts(sessionmaker, with_hook, http, now)
        async with sessionmaker() as db:
            unposted = [
                e.posted_at for e in await db.scalars(select(FindingEvent).where(FindingEvent.posted_at.is_(None)))
            ]
        assert len(unposted) == 1
        (_, failure) = (await posts(sessionmaker))[-1:][0]
        assert failure == "failed"
        async with sessionmaker() as db:
            last = (await db.scalars(select(TeamsPost).order_by(TeamsPost.id.desc()))).first()
        assert last is not None and last.error is not None
        assert "404" in last.error and "sig=secret" not in last.error  # never the URL

        channel.status = 202
        assert await teams.send_alerts(sessionmaker, with_hook, http, now) == 1
        assert channel.titles()[-1] == "BGA: 1 new P1 finding"

        # An old event gets no card of its own.
        async with sessionmaker() as db:
            db.add(KevEntry(cve_id="CVE-2025-1002", date_added=utcnow().date()))
            await db.commit()
        await match_site(sessionmaker, found["site"])
        later = now + send.ALERT_AGE + timedelta(hours=1)
        assert await teams.send_alerts(sessionmaker, with_hook, http, later) == 0
        async with sessionmaker() as db:
            assert all(e.posted_at is not None for e in await db.scalars(select(FindingEvent)))


async def test_the_digest_card_covers_the_news_since_the_last_one(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    found = await two_teams(sessionmaker)
    channel = FakeChannel()
    with_hook = settings.model_copy(update={"teams_webhook": SecretStr(WEBHOOK)})
    now = utcnow()
    async with httpx.AsyncClient(transport=httpx.MockTransport(channel.handler)) as http:
        assert await teams.send_digests(sessionmaker, settings, http, now) == []  # no webhook: nothing, no log
        done = await teams.send_digests(sessionmaker, with_hook, http, now)
        assert done == [{"scope": "Teams: BGA", "status": "empty", "news": 0}]  # the baseline is no news
        async with sessionmaker() as db:
            db.add(KevEntry(cve_id="CVE-2025-1001", date_added=utcnow().date()))
            await db.commit()
        await match_site(sessionmaker, found["site"])
        later = now + timedelta(days=1)
        done = await teams.send_digests(sessionmaker, with_hook, http, later)
        assert done == [{"scope": "Teams: BGA", "status": "sent", "news": 1}]
        assert channel.titles() == ["BGA: digest, 1 finding with news"]
        card = channel.cards[0]["attachments"][0]["content"]
        assert (
            card["actions"][0]["url"].startswith("http://localhost:8000/findings?site=bga&since=")
            or "since=" in card["actions"][0]["url"]
        )
        assert await posts(sessionmaker) == [("digest", "empty"), ("digest", "sent")]
        # The next day: nothing new since.
        done = await teams.send_digests(sessionmaker, with_hook, http, later + timedelta(days=1))
        assert done[0]["status"] == "empty" and len(channel.cards) == 1


async def test_a_test_card(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings) -> None:
    channel = FakeChannel()
    with_hook = settings.model_copy(update={"teams_webhook": SecretStr(WEBHOOK)})
    async with httpx.AsyncClient(transport=httpx.MockTransport(channel.handler)) as http:
        assert await teams.send_test(sessionmaker, with_hook, http, utcnow()) == ("sent", None)
        assert channel.titles() == ["Vulnerability radar: test card"]
        status, error = await teams.send_test(sessionmaker, settings, http, utcnow())
    assert (status, error) == ("failed", "no Teams webhook is configured (RADAR_TEAMS_WEBHOOK_FILE)")
    assert await posts(sessionmaker) == [("test", "sent"), ("test", "failed")]

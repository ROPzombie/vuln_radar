"""Mail against the database: what news a matching records, the digest and the P1 mails, and the choices."""

from __future__ import annotations

import uuid
from collections.abc import Callable, Sequence
from datetime import timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.identity.index import rebuild_product_names
from bgk_vuln_radar.matching import engine
from bgk_vuln_radar.matching.engine import match_site
from bgk_vuln_radar.models import (
    AppUser,
    Finding,
    FindingEvent,
    KevEntry,
    MailLog,
    MailSubscription,
    RawRecord,
    Site,
    SiteMatch,
    SiteMember,
    SoftwareTeam,
    SourceState,
    Team,
    TeamMember,
    VulnAffected,
    Vulnerability,
)
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.normalize import runner
from bgk_vuln_radar.normalize.runner import normalize, outdated, unfinished
from bgk_vuln_radar.notify import mail
from bgk_vuln_radar.notify.recipients import scopes
from bgk_vuln_radar.notify.send import MailFailed, send_alerts, send_digests
from fake_smtp import FakeRelay
from matching_scenario import add_software

from conftest import create_site, create_team, login, sign_in_as

pytestmark = pytest.mark.db


async def with_data(sessionmaker: async_sessionmaker[AsyncSession], *feeds: str) -> None:
    """Feeds whose first normalisation has run (by the normaliser of today, as it records)."""
    async with sessionmaker() as db:
        for feed in feeds:
            done = {"normalized_through": 1, "normalizer_version": runner.normalizer_version(feed)}
            insert = pg_insert(SourceState).values(name=feed, **done)
            await db.execute(insert.on_conflict_do_update(index_elements=[SourceState.name], set_=done))
        await db.commit()


async def add_cve(
    sessionmaker: async_sessionmaker[AsyncSession], cve_id: str, *, days_ago: int, cvss: float | None = 5.0
) -> None:
    async with sessionmaker() as db:
        db.add(
            Vulnerability(
                id=cve_id, state="published", cvss_score=cvss, published_at=utcnow() - timedelta(days=days_ago)
            )
        )
        await db.flush()
        db.add(
            VulnAffected(
                vuln_id=cve_id,
                feed="cvelist",
                origin="cna",
                key_type="vp",
                key="acme:widget",
                vendor="Acme",
                product="Widget",
                ranges=[{"status": "affected", "scheme": "generic", "fixed": "2.0"}],
                quality="range",
                platforms=[],
            )
        )
        await db.commit()
    await rebuild_product_names(sessionmaker)


async def set_cvss(sessionmaker: async_sessionmaker[AsyncSession], cve_id: str, score: float) -> None:
    async with sessionmaker() as db:
        await db.execute(update(Vulnerability).where(Vulnerability.id == cve_id).values(cvss_score=score))
        await db.commit()


async def events(sessionmaker: async_sessionmaker[AsyncSession]) -> list[tuple[str, str, str, str | None]]:
    async with sessionmaker() as db:
        rows = await db.execute(
            select(Finding.vuln_id, FindingEvent.kind, FindingEvent.priority, FindingEvent.previous)
            .join(Finding, Finding.id == FindingEvent.finding_id)
            .order_by(FindingEvent.id)
        )
        return [(cve, kind, priority, previous) for cve, kind, priority, previous in rows]


async def scenario(sessionmaker: async_sessionmaker[AsyncSession]) -> uuid.UUID:
    """A site with Acme Widget 1.0, matched once (its baseline) with an old CVE; the CVE list and KEV have data."""
    await with_data(sessionmaker, "cvelist", "cisa_kev", "epss")
    await add_cve(sessionmaker, "CVE-2025-1000", days_ago=400)
    site = await create_site(sessionmaker, "bga")
    await add_software(sessionmaker, site, [("Acme", "Widget", "1.0", "Microsoft Windows 11")])
    await match_site(sessionmaker, site)
    return site


async def test_news_is_what_changed_since_the_baseline(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    site = await scenario(sessionmaker)
    assert await events(sessionmaker) == []  # the site's first matching is its baseline

    await add_cve(sessionmaker, "CVE-2026-2000", days_ago=1)
    async with sessionmaker() as db:
        db.add(KevEntry(cve_id="CVE-2025-1000", date_added=utcnow().date()))
        await db.commit()
    summary = await match_site(sessionmaker, site)
    assert summary.news == 2
    assert sorted(await events(sessionmaker)) == [
        ("CVE-2025-1000", "raised", "P1", "P4"),
        ("CVE-2026-2000", "new", "P4", None),
    ]

    # A score that comes only now: news for a new CVE, a correction for an old one.
    await set_cvss(sessionmaker, "CVE-2026-2000", 9.8)
    await add_cve(sessionmaker, "CVE-2025-3000", days_ago=400)
    await match_site(sessionmaker, site)
    await set_cvss(sessionmaker, "CVE-2025-3000", 9.8)
    await match_site(sessionmaker, site)
    news = await events(sessionmaker)
    assert ("CVE-2026-2000", "raised", "P2", "P4") in news
    assert [e for e in news if e[0] == "CVE-2025-3000"] == [("CVE-2025-3000", "new", "P4", None)]


async def test_a_feeds_first_load_raises_without_news(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    site = await scenario(sessionmaker)
    await add_cve(sessionmaker, "CVE-2026-4000", days_ago=2, cvss=None)
    await match_site(sessionmaker, site)
    # NVD arrives (its first load) and scores the new CVE: the raise rests on a feed new to the site.
    await with_data(sessionmaker, "nvd")
    await set_cvss(sessionmaker, "CVE-2026-4000", 9.8)
    await match_site(sessionmaker, site)
    assert [e for e in await events(sessionmaker) if e[1] == "raised"] == []


async def subscriber(
    sessionmaker: async_sessionmaker[AsyncSession],
    site: uuid.UUID,
    email: str,
    *,
    team: uuid.UUID | None = None,
    language: str = "en",
) -> uuid.UUID:
    async with sessionmaker() as db:
        user = AppUser(
            auth_source="oidc",
            issuer="https://idp.test",
            subject=email,
            display_name=email,
            email=email,
            mail_language=language,
        )
        db.add(user)
        await db.flush()
        if team is None:
            db.add(SiteMember(site_id=site, user_id=user.id, source="manual", role="viewer"))
        else:
            db.add(TeamMember(team_id=team, user_id=user.id, source="manual", role="viewer"))
        db.add(MailSubscription(user_id=user.id, site_id=site, team_id=team, digest=True, alerts=True))
        await db.commit()
        return user.id


@pytest.fixture
def relay(monkeypatch: pytest.MonkeyPatch) -> FakeRelay:
    fake = FakeRelay()
    monkeypatch.setattr(mail.smtplib, "SMTP", fake.client())
    return fake


@pytest.fixture
def mailing(settings: Settings) -> Settings:
    return settings.model_copy(update={"smtp_host": "relay.test", "mail_from": "Radar <radar@example.org>"})


async def test_nobody_gets_mail_without_asking(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    site = await scenario(sessionmaker)
    async with sessionmaker() as db:
        assert await scopes(db) == []
        # A subscription of someone who lost the access, or has no address, counts for nothing.
        db.add(
            AppUser(auth_source="oidc", issuer="https://idp.test", subject="gone", display_name="Gone", email="g@x.org")
        )
        await db.flush()
        gone = await db.scalar(select(AppUser.id).where(AppUser.subject == "gone"))
        db.add(MailSubscription(user_id=gone, site_id=site))
        await db.commit()
        assert await scopes(db) == []


async def test_digest_and_p1_mails(
    sessionmaker: async_sessionmaker[AsyncSession], mailing: Settings, relay: FakeRelay
) -> None:
    site = await scenario(sessionmaker)
    team = await create_team(sessionmaker, site, "windows", "Windows clients")
    await subscriber(sessionmaker, site, "anna@example.org")
    async with sessionmaker() as db:
        await db.execute(update(Site).where(Site.id == site).values(mailboxes=["it-bga@example.org"]))
        await db.execute(update(Team).where(Team.id == team).values(mailboxes=["windows@example.org"]))
        await db.commit()
    async with sessionmaker() as db:
        db.add(KevEntry(cve_id="CVE-2025-1000", date_added=utcnow().date()))
        await db.commit()
    await add_cve(sessionmaker, "CVE-2026-2000", days_ago=1)
    await match_site(sessionmaker, site)

    # The P1 mail: to the site's recipients; the team owns no software, so its mailbox gets none.
    assert await send_alerts(sessionmaker, mailing, utcnow()) == 1
    assert sorted(relay.to()) == ["anna@example.org", "it-bga@example.org"]
    assert relay.messages[0]["Subject"] == "P1 in BGA: CVE-2025-1000 in Widget"
    assert await send_alerts(sessionmaker, mailing, utcnow()) == 0  # each P1 once

    relay.messages.clear()
    done = await send_digests(sessionmaker, mailing, utcnow())
    assert {d["scope"]: d["status"] for d in done} == {"BGA": "sent", "BGA / Windows clients": "empty"}
    assert sorted(relay.to()) == ["anna@example.org", "it-bga@example.org"]
    text = relay.messages[0].get_body(("plain",)).get_content()  # type: ignore[union-attr]
    assert "- Widget 1.0 (Microsoft Windows 11)\n  CVE-2025-1000 · in CISA KEV · raised from P4 · update to 2.0" in text
    assert "Also new: 1 P4" in text

    # The next digest starts where this one ended: nothing new.
    relay.messages.clear()
    assert {d["status"] for d in await send_digests(sessionmaker, mailing, utcnow())} == {"empty"}
    assert relay.messages == []

    # The team's software: its digest has its news.
    async with sessionmaker() as db:
        software = await db.scalar(select(Finding.software_id).where(Finding.vuln_id == "CVE-2026-2000"))
        db.add(SoftwareTeam(software_id=software, team_id=team, installations=1))
        await db.commit()
    await add_cve(sessionmaker, "CVE-2026-2001", days_ago=1)
    await match_site(sessionmaker, site)
    relay.messages.clear()
    await send_digests(sessionmaker, mailing, utcnow())
    assert sorted(relay.to()) == ["anna@example.org", "it-bga@example.org", "windows@example.org"]


async def test_without_a_relay_the_digest_fails_quietly_and_p1_mails_wait(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, relay: FakeRelay
) -> None:
    site = await scenario(sessionmaker)
    await subscriber(sessionmaker, site, "anna@example.org")
    async with sessionmaker() as db:
        db.add(KevEntry(cve_id="CVE-2025-1000", date_added=utcnow().date()))
        await db.commit()
    await match_site(sessionmaker, site)

    assert [d["status"] for d in await send_digests(sessionmaker, settings, utcnow())] == ["failed"]
    assert await send_alerts(sessionmaker, settings, utcnow()) == 0
    async with sessionmaker() as db:
        (logged,) = await db.scalars(select(MailLog))
        waiting = await db.scalar(select(FindingEvent.alerted_at))
    assert logged.error == "MailNotConfigured: no SMTP relay is configured (RADAR_SMTP_HOST)"
    assert waiting is None
    # A day later they are the digest's: no mail of their own.
    await send_alerts(sessionmaker, settings, utcnow() + timedelta(days=1, minutes=1))
    async with sessionmaker() as db:
        assert await db.scalar(select(FindingEvent.alerted_at)) is not None
    assert relay.messages == []


async def test_a_refused_recipient_and_a_relay_that_is_down(
    sessionmaker: async_sessionmaker[AsyncSession], mailing: Settings, relay: FakeRelay
) -> None:
    site = await scenario(sessionmaker)
    await subscriber(sessionmaker, site, "anna@example.org")
    await subscriber(sessionmaker, site, "gone@example.org")
    async with sessionmaker() as db:
        db.add(KevEntry(cve_id="CVE-2025-1000", date_added=utcnow().date()))
        await db.commit()
    await match_site(sessionmaker, site)

    relay.down = True
    with pytest.raises(MailFailed):
        await send_alerts(sessionmaker, mailing, utcnow())
    async with sessionmaker() as db:
        assert await db.scalar(select(FindingEvent.alerted_at)) is None  # tried again by the job's retry

    relay.down, relay.refuse = False, {"gone@example.org"}
    assert await send_alerts(sessionmaker, mailing, utcnow()) == 1
    async with sessionmaker() as db:
        logged = (await db.scalars(select(MailLog).where(MailLog.status == "partly"))).one()
    assert logged.refused == ["gone@example.org"] and relay.to() == ["anna@example.org"]


async def test_each_user_chooses_their_own_mail(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    site = await create_site(sessionmaker, "bga")
    await create_team(sessionmaker, site, "windows", "Windows clients")
    await create_site(sessionmaker, "bgv")
    csrf = await sign_in_as(client, sessionmaker, settings, name="tom", team_roles={"bga/windows": "viewer"})
    headers = {"X-CSRF-Token": csrf}

    mine = (await client.get("/api/me/mail")).json()
    assert (mine["email"], mine["relay"]) == (None, False)
    assert [(s["site"], s["team"], s["digest"], s["alerts"]) for s in mine["scopes"]] == [
        ("bga", "windows", False, False)  # his team only: not the whole site, not other sites
    ]
    chosen = await client.put(
        "/api/me/mail", json={"site": "bga", "team": "windows", "digest": True, "alerts": False}, headers=headers
    )
    assert [(s["digest"], s["alerts"]) for s in chosen.json()["scopes"]] == [(True, False)]
    whole = await client.put("/api/me/mail", json={"site": "bga", "digest": True, "alerts": True}, headers=headers)
    assert whole.status_code == 404
    off = await client.put(
        "/api/me/mail", json={"site": "bga", "team": "windows", "digest": False, "alerts": False}, headers=headers
    )
    assert [(s["digest"], s["alerts"]) for s in off.json()["scopes"]] == [(False, False)]
    async with sessionmaker() as db:
        assert (await db.scalars(select(MailSubscription))).all() == []

    # The preview of his team's digest, not of the whole site's.
    assert (await client.get("/api/sites/bga/mail/preview")).status_code == 403
    preview = (await client.get("/api/sites/bga/mail/preview", params={"team": "windows"})).json()
    assert preview["news"] == 0 and preview["subject"].startswith("Vulnerability radar BGA / Windows clients")


async def test_owners_add_shared_mailboxes(
    client: httpx.AsyncClient, make_admin: Callable[..., object], sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    await create_site(sessionmaker, "bga")
    info = await login(client, await make_admin())  # type: ignore[misc]
    headers = {"X-CSRF-Token": str(info["csrf_token"])}
    await client.post("/api/sites/bga/teams", json={"slug": "windows", "name": "Windows clients"}, headers=headers)

    site = await client.patch(
        "/api/sites/bga", json={"mailboxes": ["IT-BGA@example.org", "it-bga@example.org"]}, headers=headers
    )
    assert site.json()["mailboxes"] == ["IT-BGA@example.org"]
    bad = await client.patch("/api/sites/bga", json={"mailboxes": ["not an address"]}, headers=headers)
    assert bad.status_code == 422
    team = await client.patch(
        "/api/sites/bga/teams/windows", json={"mailboxes": ["windows@example.org"]}, headers=headers
    )
    assert team.json()["mailboxes"] == ["windows@example.org"]
    assert (await client.get("/api/sites/bga/mail/log")).json() == []


async def test_each_recipient_gets_their_language(
    sessionmaker: async_sessionmaker[AsyncSession], mailing: Settings, relay: FakeRelay
) -> None:
    site = await scenario(sessionmaker)
    await subscriber(sessionmaker, site, "anna@example.org", language="de")
    async with sessionmaker() as db:
        await db.execute(update(Site).where(Site.id == site).values(mailboxes=["it-bga@example.org"]))
        db.add(KevEntry(cve_id="CVE-2025-1000", date_added=utcnow().date()))
        await db.commit()
    await match_site(sessionmaker, site)
    await send_digests(sessionmaker, mailing, utcnow())
    subjects = {str(m["To"]): str(m["Subject"]) for m in relay.messages}
    assert subjects["anna@example.org"].startswith("Verwundbarkeitsradar BGA: 1 P1")
    assert subjects["it-bga@example.org"].startswith("Vulnerability radar BGA: 1 P1")


async def test_the_language_of_ones_own_mail_and_of_shared_mailboxes(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    await create_site(sessionmaker, "bga")
    csrf = await sign_in_as(client, sessionmaker, settings, name="eva", site_roles={"bga": "owner"})
    headers = {"X-CSRF-Token": csrf}
    assert (await client.get("/api/me/mail")).json()["language"] == "en"
    chosen = await client.put("/api/me/mail/language", json={"language": "de"}, headers=headers)
    assert chosen.json()["language"] == "de"
    # The preview speaks the caller's language, unless asked for another.
    assert (await client.get("/api/sites/bga/mail/preview")).json()["subject"].startswith("Verwundbarkeitsradar BGA")
    english = (await client.get("/api/sites/bga/mail/preview", params={"language": "en"})).json()
    assert english["subject"].startswith("Vulnerability radar BGA")
    assert (await client.put("/api/me/mail/language", json={"language": "fr"}, headers=headers)).status_code == 422

    site = await client.patch("/api/sites/bga", json={"mail_language": "de"}, headers=headers)
    assert site.json()["mail_language"] == "de"


def cve_record(cve_id: str, fixed: str) -> dict[str, object]:
    """A CVE 5 record of Acme Widget that names its fix twice, as Google's Chrome records do."""
    return {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.1",
        "cveMetadata": {"cveId": cve_id, "state": "PUBLISHED", "datePublished": "2024-01-10T10:00:00Z"},
        "containers": {
            "cna": {
                "descriptions": [{"lang": "en", "value": "A flaw in Widget."}],
                "affected": [
                    {
                        "vendor": "Acme",
                        "product": "Widget",
                        "versions": [
                            {"version": fixed, "lessThan": fixed, "status": "affected", "versionType": "custom"}
                        ],
                    }
                ],
            }
        },
    }


async def store_records(sessionmaker: async_sessionmaker[AsyncSession], *records: dict[str, object]) -> None:
    async with sessionmaker() as db:
        for record in records:
            cve_id = record["cveMetadata"]["cveId"]  # type: ignore[index]
            db.add(RawRecord(source="cvelist", source_id=cve_id, payload=record, sha256=cve_id, fetched_at=utcnow()))
        await db.commit()


async def test_normalising_all_records_again_brings_corrections_not_news(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    site = await scenario(sessionmaker)
    async with sessionmaker() as db:  # normalised before, by the normaliser of version 1
        await db.execute(update(SourceState).where(SourceState.name == "cvelist").values(normalizer_version=1))
        await db.commit()
        assert await outdated(db, "cvelist")
    # A record the old normaliser read as an empty range; the improved one as "below 2.0".
    await store_records(sessionmaker, cve_record("CVE-2024-5000", "2.0"))
    await normalize(sessionmaker, "cvelist", everything=True)
    await rebuild_product_names(sessionmaker)
    await match_site(sessionmaker, site)
    async with sessionmaker() as db:
        assert not await outdated(db, "cvelist")
        finding = (await db.scalars(select(Finding).where(Finding.vuln_id == "CVE-2024-5000"))).one()
    assert finding.is_baseline and await events(sessionmaker) == []

    # The next new record is news again.
    await store_records(sessionmaker, cve_record("CVE-2026-5001", "2.0"))
    await normalize(sessionmaker, "cvelist", everything=True)  # a second full run: still corrections
    await match_site(sessionmaker, site)
    assert await events(sessionmaker) == []
    await match_site(sessionmaker, site)
    async with sessionmaker() as db:
        db.add(KevEntry(cve_id="CVE-2024-5000", date_added=utcnow().date()))
        await db.commit()
    await match_site(sessionmaker, site)
    assert await events(sessionmaker) == [("CVE-2024-5000", "raised", "P1", "P4")]


async def test_from_an_update_with_a_better_normaliser_its_feed_brings_corrections(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """Before the normalisation of all records starts, the update's matcher reads the old records anew
    (Mozilla's, which list only the fixes): what a matching then brings is no news either."""
    site = await scenario(sessionmaker)
    async with sessionmaker() as db:  # normalised by the normaliser of version 1: all due again
        await db.execute(update(SourceState).where(SourceState.name == "cvelist").values(normalizer_version=1))
        await db.commit()
    await add_cve(sessionmaker, "CVE-2026-5100", days_ago=1)
    await match_site(sessionmaker, site)
    async with sessionmaker() as db:
        finding = (await db.scalars(select(Finding).where(Finding.vuln_id == "CVE-2026-5100"))).one()
    assert finding.is_baseline and await events(sessionmaker) == []


async def test_matchings_while_all_records_are_normalised_again_bring_no_news(
    sessionmaker: async_sessionmaker[AsyncSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """However many matchings run meanwhile (each feed run with changes brings one), the corrections stay
    baseline: before, the second of them knew the feed's new generation and took them for news."""
    site = await scenario(sessionmaker)
    await store_records(sessionmaker, *(cve_record(f"CVE-2024-500{n}", "2.0") for n in range(3)))
    normalise = runner.NORMALIZERS["cvelist"]
    batches = 0

    async def match_then_normalise(db: AsyncSession, rows: Sequence[Any]) -> int:
        nonlocal batches
        batches += 1
        if batches > 1:  # the batch before is committed
            await match_site(sessionmaker, site)
        return await normalise(db, rows)

    monkeypatch.setitem(runner.NORMALIZERS, "cvelist", match_then_normalise)
    await normalize(sessionmaker, "cvelist", everything=True, batch_size=1)
    assert batches == 3
    await match_site(sessionmaker, site)
    async with sessionmaker() as db:
        baseline = set(await db.scalars(select(Finding.vuln_id).where(Finding.is_baseline)))
    assert {"CVE-2024-5000", "CVE-2024-5001", "CVE-2024-5002"} <= baseline
    assert await events(sessionmaker) == []

    # Done: news again.
    await add_cve(sessionmaker, "CVE-2026-5003", days_ago=1)
    await match_site(sessionmaker, site)
    assert await events(sessionmaker) == [("CVE-2026-5003", "new", "P4", None)]


async def test_a_normalisation_of_all_records_while_a_matching_reads_brings_no_news(
    sessionmaker: async_sessionmaker[AsyncSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """It may start and end between the matching's look at the feeds and its reading of the data."""
    site = await scenario(sessionmaker)
    await store_records(sessionmaker, cve_record("CVE-2024-5000", "2.0"))
    statements = engine._statements

    async def normalised_meanwhile(db: AsyncSession, entries: Any) -> Any:
        await normalize(sessionmaker, "cvelist", everything=True)
        return await statements(db, entries)

    monkeypatch.setattr(engine, "_statements", normalised_meanwhile)
    await match_site(sessionmaker, site)
    async with sessionmaker() as db:
        finding = (await db.scalars(select(Finding).where(Finding.vuln_id == "CVE-2024-5000"))).one()
    assert finding.is_baseline and await events(sessionmaker) == []


async def test_a_normalisation_of_all_records_that_stopped_short_is_done_again_first(
    sessionmaker: async_sessionmaker[AsyncSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed job or a worker stopped by an update: the feed brings no news until all records are done."""
    site = await scenario(sessionmaker)
    await store_records(sessionmaker, cve_record("CVE-2024-5000", "2.0"), cve_record("CVE-2024-5001", "2.0"))
    normalise = runner.NORMALIZERS["cvelist"]

    async def stops_short(db: AsyncSession, rows: Sequence[Any]) -> int:
        if rows[0].source_id == "CVE-2024-5001":
            raise RuntimeError("worker stopped")
        return await normalise(db, rows)

    monkeypatch.setitem(runner.NORMALIZERS, "cvelist", stops_short)
    with pytest.raises(RuntimeError):
        await normalize(sessionmaker, "cvelist", everything=True, batch_size=1)
    await match_site(sessionmaker, site)  # finds the first record's correction
    async with sessionmaker() as db:
        assert await unfinished(db, "cvelist")
        recorded = await db.get(SiteMatch, site)
    assert recorded is not None and not [tag for tag in recorded.feeds if tag.startswith("cvelist")]
    assert await events(sessionmaker) == []

    # The next normalisation of the feed, for whatever reason it runs, does all records.
    monkeypatch.setitem(runner.NORMALIZERS, "cvelist", normalise)
    assert (await normalize(sessionmaker, "cvelist")).records == 2
    async with sessionmaker() as db:
        assert not await unfinished(db, "cvelist")
    await match_site(sessionmaker, site)
    await add_cve(sessionmaker, "CVE-2026-5002", days_ago=1)
    await match_site(sessionmaker, site)
    assert await events(sessionmaker) == [("CVE-2026-5002", "new", "P4", None)]

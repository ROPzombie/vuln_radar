"""Triage against the database: who gives a finding which status, accepted risks and their end."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.matching.engine import match_site
from bgk_vuln_radar.models import (
    AuditLog,
    Finding,
    FindingEvent,
    KevEntry,
    Software,
)
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.notify.recipients import Scope
from bgk_vuln_radar.notify.report import digest_report, render_digest
from bgk_vuln_radar.triage import end_expired_acceptances, latest_review, today
from findings_scenario import two_teams

from conftest import sign_in_as

pytestmark = pytest.mark.db

TRIAGE = "/api/sites/bga/findings/triage"


async def finding(sessionmaker: async_sessionmaker[AsyncSession], finding_id: str) -> Finding:
    async with sessionmaker() as db:
        row = await db.get(Finding, uuid.UUID(finding_id))
    assert row is not None
    return row


async def test_analysts_triage_and_viewers_only_read(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    found = await two_teams(sessionmaker)
    one = {"status": "acknowledged", "finding_ids": [found["CVE-2025-1001"]]}
    csrf = await sign_in_as(client, sessionmaker, settings, name="vic", site_roles={"bga": "viewer"})
    assert (await client.post(TRIAGE, json=one, headers={"X-CSRF-Token": csrf})).status_code == 403
    detail = (await client.get(f"/api/sites/bga/findings/{found['CVE-2025-1001']}")).json()
    assert (detail["may_triage"], detail["may_accept_risk"]) == (False, False)

    headers = {
        "X-CSRF-Token": await sign_in_as(client, sessionmaker, settings, name="ana", site_roles={"bga": "analyst"})
    }
    done = await client.post(TRIAGE, json={**one, "reason": "  patch planned  "}, headers=headers)
    assert done.json() == {"changed": 1, "unchanged": 0, "refused": 0}
    again = await client.post(TRIAGE, json={**one, "reason": "patch planned"}, headers=headers)
    assert again.json() == {"changed": 0, "unchanged": 1, "refused": 0}
    detail = (await client.get(f"/api/sites/bga/findings/{found['CVE-2025-1001']}")).json()
    assert (detail["status"], detail["status_reason"], detail["triaged_by"]) == ("acknowledged", "patch planned", "ana")
    assert (detail["may_triage"], detail["may_accept_risk"]) == (True, False)
    async with sessionmaker() as db:
        entry = (await db.scalars(select(AuditLog).where(AuditLog.action == "finding.triage"))).one()
    assert (entry.actor_name, entry.details["findings"]) == ("ana", [found["CVE-2025-1001"]])


async def test_reasons_and_who_accepts_a_risk(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    found = await two_teams(sessionmaker)
    ids = [found["CVE-2025-1001"]]
    headers = {
        "X-CSRF-Token": await sign_in_as(client, sessionmaker, settings, name="ana", site_roles={"bga": "analyst"})
    }
    assert (
        await client.post(TRIAGE, json={"status": "not_affected", "finding_ids": ids}, headers=headers)
    ).status_code == 422
    not_affected = {"status": "not_affected", "reason": "the module is not loaded", "finding_ids": ids}
    assert (await client.post(TRIAGE, json=not_affected, headers=headers)).json()["changed"] == 1
    day = today(utcnow())
    accepted = {"status": "risk_accepted", "reason": "isolated test system", "finding_ids": ids}
    in_a_month = {**accepted, "review_by": (day + timedelta(days=30)).isoformat()}
    assert (await client.post(TRIAGE, json=in_a_month, headers=headers)).status_code == 403  # owners only

    headers = {
        "X-CSRF-Token": await sign_in_as(client, sessionmaker, settings, name="olga", site_roles={"bga": "owner"})
    }
    for review_by in (None, day.isoformat(), (latest_review(day) + timedelta(days=1)).isoformat()):
        assert (
            await client.post(TRIAGE, json={**accepted, "review_by": review_by}, headers=headers)
        ).status_code == 422
    dated = {"status": "in_progress", "review_by": in_a_month["review_by"], "finding_ids": ids}
    assert (await client.post(TRIAGE, json=dated, headers=headers)).status_code == 422  # a date only for risk accepted
    last_day = {**accepted, "review_by": latest_review(day).isoformat()}
    assert (await client.post(TRIAGE, json=last_day, headers=headers)).json()["changed"] == 1
    accepted_finding = await finding(sessionmaker, found["CVE-2025-1001"])
    assert (accepted_finding.status, accepted_finding.review_by) == ("risk_accepted", latest_review(day))
    detail = (await client.get(f"/api/sites/bga/findings/{found['CVE-2025-1001']}")).json()
    assert detail["may_accept_risk"] is True


async def test_team_analysts_triage_their_teams_software(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    found = await two_teams(sessionmaker)
    csrf = await sign_in_as(client, sessionmaker, settings, name="tim", team_roles={"bga/linux": "viewer"})
    viewer = {"status": "acknowledged", "finding_ids": [found["CVE-2025-1001"]]}
    assert (await client.post(TRIAGE, json=viewer, headers={"X-CSRF-Token": csrf})).status_code == 403

    csrf = await sign_in_as(client, sessionmaker, settings, name="lea", team_roles={"bga/linux": "analyst"})
    both = {"status": "acknowledged", "finding_ids": [found["CVE-2025-1001"], found["CVE-2025-2001"]]}
    done = await client.post(TRIAGE, json=both, headers={"X-CSRF-Token": csrf})
    assert done.json() == {"changed": 1, "unchanged": 0, "refused": 1}  # Gadget is team Windows'
    assert (await finding(sessionmaker, found["CVE-2025-2001"])).status == "new"


async def test_a_software_entry_at_once_and_open_or_settled(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    found = await two_teams(sessionmaker)
    headers = {
        "X-CSRF-Token": await sign_in_as(client, sessionmaker, settings, name="ana", site_roles={"bga": "analyst"})
    }
    not_affected = {"status": "not_affected", "reason": "not reachable", "finding_ids": [found["CVE-2025-1002"]]}
    await client.post(TRIAGE, json=not_affected, headers=headers)
    # The entry's open findings only: the settled one stays as it is.
    entry = {"status": "in_progress", "reason": "rollout of 2.1", "software_id": found["widget"]}
    assert (await client.post(TRIAGE, json=entry, headers=headers)).json() == {
        "changed": 1,
        "unchanged": 0,
        "refused": 0,
    }
    assert (await finding(sessionmaker, found["CVE-2025-1002"])).status == "not_affected"
    both = {"status": "in_progress", "finding_ids": [found["CVE-2025-1001"]], "software_id": found["widget"]}
    assert (await client.post(TRIAGE, json=both, headers=headers)).status_code == 422

    def listed(status: str) -> Any:
        return client.get("/api/sites/bga/findings", params={"status": status})

    assert sorted(f["vuln_id"] for f in (await listed("open")).json()["items"]) == ["CVE-2025-1001", "CVE-2025-2001"]
    assert [f["vuln_id"] for f in (await listed("settled")).json()["items"]] == ["CVE-2025-1002"]
    assert (await client.get("/api/sites/bga/findings/summary")).json()["open"] == 2


async def test_resolved_findings_are_the_matchers(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    found = await two_teams(sessionmaker)
    async with sessionmaker() as db:  # Widget updated to 2.1: both its CVEs fixed
        await db.execute(update(Software).where(Software.product == "Widget").values(version="2.1"))
        await db.commit()
    await match_site(sessionmaker, found["site"])
    headers = {
        "X-CSRF-Token": await sign_in_as(client, sessionmaker, settings, name="ana", site_roles={"bga": "analyst"})
    }
    done = await client.post(
        TRIAGE, json={"status": "acknowledged", "finding_ids": [found["CVE-2025-1001"]]}, headers=headers
    )
    assert done.json() == {"changed": 0, "unchanged": 0, "refused": 1}
    assert (await client.get(f"/api/sites/bga/findings/{found['CVE-2025-1001']}")).json()["may_triage"] is False


async def test_news_ends_an_accepted_risk(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    found = await two_teams(sessionmaker)
    headers = {
        "X-CSRF-Token": await sign_in_as(client, sessionmaker, settings, name="olga", site_roles={"bga": "owner"})
    }
    review_by = (today(utcnow()) + timedelta(days=30)).isoformat()
    for cve_id in ("CVE-2025-1002", "CVE-2025-2001"):
        accept = {
            "status": "risk_accepted",
            "reason": "isolated",
            "review_by": review_by,
            "finding_ids": [found[cve_id]],
        }
        assert (await client.post(TRIAGE, json=accept, headers=headers)).json()["changed"] == 1
    async with sessionmaker() as db:  # one of them is exploited now
        db.add(KevEntry(cve_id="CVE-2025-1002", date_added=utcnow().date()))
        await db.commit()
    await match_site(sessionmaker, found["site"])
    ended = await finding(sessionmaker, found["CVE-2025-1002"])
    assert (ended.status, ended.status_reason, ended.review_by) == ("new", "risk acceptance ended: raised to P1", None)
    assert ended.triaged_by is None  # the radar set it back, not Olga
    assert (await finding(sessionmaker, found["CVE-2025-2001"])).status == "risk_accepted"
    async with sessionmaker() as db:
        kinds = [(e.kind, e.priority) for e in await db.scalars(select(FindingEvent))]
    assert kinds == [("raised", "P1")]


async def test_an_acceptance_runs_out_after_its_review_date(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    found = await two_teams(sessionmaker)
    headers = {
        "X-CSRF-Token": await sign_in_as(client, sessionmaker, settings, name="olga", site_roles={"bga": "owner"})
    }
    now = utcnow()
    tomorrow = (today(now) + timedelta(days=1)).isoformat()
    accept = {
        "status": "risk_accepted",
        "reason": "isolated",
        "review_by": tomorrow,
        "finding_ids": [found["CVE-2025-1001"]],
    }
    await client.post(TRIAGE, json=accept, headers=headers)
    assert await end_expired_acceptances(sessionmaker, now + timedelta(days=1)) == 0  # its last day
    later = now + timedelta(days=2)
    assert await end_expired_acceptances(sessionmaker, later) == 1
    reopened = await finding(sessionmaker, found["CVE-2025-1001"])
    assert (reopened.status, reopened.review_by, reopened.triaged_by) == ("new", None, None)
    assert reopened.status_reason == f"risk acceptance ran out on {tomorrow}"
    async with sessionmaker() as db:
        event = (await db.scalars(select(FindingEvent))).one()
        report = await digest_report(db, Scope(found["site"], "bga", "BGA"), now, later + timedelta(minutes=1))
    assert (event.kind, event.alerted_at is not None) == ("review", True)  # the digest names it, no P1 mail
    text = render_digest(report, "https://x").text
    assert "  CVE-2025-1001 · CVSS 9.8 · risk acceptance ran out" in text


async def test_a_finding_that_applies_again_starts_afresh(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    found = await two_teams(sessionmaker)
    headers = {
        "X-CSRF-Token": await sign_in_as(client, sessionmaker, settings, name="ana", site_roles={"bga": "analyst"})
    }
    await client.post(TRIAGE, json={"status": "in_progress", "finding_ids": [found["CVE-2025-1001"]]}, headers=headers)
    for version in ("2.1", "1.0"):  # updated, then the old version again (a restored image)
        async with sessionmaker() as db:
            await db.execute(update(Software).where(Software.product == "Widget").values(version=version))
            await db.commit()
        await match_site(sessionmaker, found["site"])
    again = await finding(sessionmaker, found["CVE-2025-1001"])
    assert (again.status, again.triaged_by, again.triaged_at) == ("new", None, None)


async def test_settled_findings_leave_the_mails(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    """News from before the decision is no news once a finding is settled: an accepted risk too."""
    found = await two_teams(sessionmaker)
    now = utcnow()
    async with sessionmaker() as db:
        for cve_id in ("CVE-2025-1001", "CVE-2025-1002"):
            finding_id = uuid.UUID(found[cve_id])
            db.add(FindingEvent(site_id=found["site"], finding_id=finding_id, kind="new", priority="P2", at=now))
        await db.commit()
    headers = {
        "X-CSRF-Token": await sign_in_as(client, sessionmaker, settings, name="olga", site_roles={"bga": "owner"})
    }
    review_by = (today(now) + timedelta(days=30)).isoformat()
    accept = {"status": "risk_accepted", "reason": "isolated", "review_by": review_by}
    await client.post(TRIAGE, json={**accept, "finding_ids": [found["CVE-2025-1001"]]}, headers=headers)
    async with sessionmaker() as db:
        report = await digest_report(db, Scope(found["site"], "bga", "BGA"), now - timedelta(hours=1), utcnow())
    # The accepted P2 is gone; the other one, a P4, is counted.
    assert report.items == [] and (report.counts["P2"], report.counts["P4"]) == (0, 1)

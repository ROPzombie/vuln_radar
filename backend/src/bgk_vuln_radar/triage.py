"""Triage: what a site's people decide about a finding, and when a decision runs out.

Analysts set a finding acknowledged, in progress, mitigated or not affected,
the last with a reason: the site's analysts for all of it, a team's analysts for
their team's software. Only the site's owners (admins are owners everywhere)
accept a risk, with a reason and a review date at most six months ahead
(decided 2026-10-27). The day after that date the finding is open again, with
the event ``review``: the next digest names it. News that raises a finding with
an accepted risk to P1 or P2 ends the acceptance (``matching/engine.py``).
``resolved`` is the matcher's: it follows the software, not a decision.
"""

from __future__ import annotations

import calendar
from datetime import date, datetime
from zoneinfo import ZoneInfo

import structlog
from sqlalchemy import func, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.bulk import copy_rows, table_of
from bgk_vuln_radar.models import Finding, FindingEvent

log = structlog.get_logger(__name__)

LOCAL_TIME = ZoneInfo("Europe/Berlin")
#: A risk is accepted for this long at most.
MAX_MONTHS = 6
#: Statuses that need a reason.
NEEDS_REASON = frozenset({"not_affected", "risk_accepted"})


def today(now: datetime) -> date:
    """The day in German time: review dates are days there."""
    return now.astimezone(LOCAL_TIME).date()


def latest_review(day: date) -> date:
    """Six months after ``day``; the month's last day where it is shorter (31 August → 28 February)."""
    month = day.month - 1 + MAX_MONTHS
    year, month = day.year + month // 12, month % 12 + 1
    return day.replace(year=year, month=month, day=min(day.day, calendar.monthrange(year, month)[1]))


def problem(status: str, reason: str | None, review_by: date | None, day: date) -> str | None:
    """What is wrong with a status change, or None."""
    if status in NEEDS_REASON and not (reason or "").strip():
        return "not affected and risk accepted need a reason"
    if status != "risk_accepted":
        return "only an accepted risk has a review date" if review_by is not None else None
    if review_by is None:
        return "an accepted risk needs a review date"
    if review_by <= day:
        return "the review date must be in the future"
    if review_by > latest_review(day):
        return f"a risk is accepted for {MAX_MONTHS} months at most: until {latest_review(day).isoformat()}"
    return None


async def end_expired_acceptances(sessionmaker: async_sessionmaker[AsyncSession], now: datetime) -> int:
    """Open again the findings whose risk acceptance ran out, each with a ``review`` event for the next digest
    (no P1 mail: the vulnerability brought no news); returns how many."""
    reason = func.concat("risk acceptance ran out on ", func.to_char(Finding.review_by, "YYYY-MM-DD"))
    async with sessionmaker() as db:
        ended = (
            await db.execute(
                update(Finding)
                .where(Finding.status == "risk_accepted", Finding.review_by < today(now))
                .values(status="new", status_reason=reason, review_by=None, triaged_by=None, triaged_at=None)
                .returning(Finding.id, Finding.site_id, Finding.priority, Finding.status_reason)
            )
        ).all()
        events = [
            {
                "site_id": site_id,
                "finding_id": finding_id,
                "kind": "review",
                "priority": priority,
                "previous": None,
                "reason": why,
                "at": now,
                "alerted_at": now,
            }
            for finding_id, site_id, priority, why in ended
        ]
        await copy_rows(db, table_of(FindingEvent), events)
        await db.commit()
    if ended:
        log.info("triage.acceptances_ended", findings=len(ended))
    return len(ended)

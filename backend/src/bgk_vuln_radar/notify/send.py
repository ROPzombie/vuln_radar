"""What mail is due, sending it, and the log of it (``mail_log``).

- **Digest**, weekdays at 07:00 German time: for each site and team with digest
  recipients, the news since its last digest (one sent, or one that found
  nothing); Monday's covers the weekend. At most a week back: a relay missing
  or down for long brings no old news. Nothing new: no mail, logged as
  ``empty``. A digest that could not be sent is tried again by the job's
  retries, and else covered by the next one.
- **P1 mails**, after each matching and every quarter of an hour: the new P1
  events not mailed yet, for each scope with P1 recipients; then the events
  are marked. Events older than a day get no mail of their own (the digest has
  them); without a relay they wait for it that long.
- Each recipient gets a message of their own, in their language; one the
  relay refuses does not stop the others.
"""

from __future__ import annotations

import asyncio
import html
import smtplib
import uuid
from collections import defaultdict
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

import structlog
from jinja2 import TemplateError
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import FindingEvent, MailLog
from bgk_vuln_radar.notify.mail import MailNotConfigured, deliver, message, ready
from bgk_vuln_radar.notify.recipients import Recipient, Scope, scopes
from bgk_vuln_radar.notify.report import (
    LOCAL_TIME,
    Rendered,
    Report,
    alert_report,
    digest_report,
    render_alert,
    render_digest,
)

log = structlog.get_logger(__name__)

DIGEST_HOUR = 7
#: A digest reports news of at most a week.
MAX_PERIOD = timedelta(days=7)
#: Older P1 events get no mail of their own.
ALERT_AGE = timedelta(days=1)


class MailFailed(RuntimeError):
    """Some mails could not be sent; the job's retry tries them again."""


def is_digest_hour(timestamp: int) -> bool:
    """Whether a periodic trigger at ``timestamp`` (UTC seconds) is 07:00 in Berlin."""
    return datetime.fromtimestamp(timestamp, LOCAL_TIME).hour == DIGEST_HOUR


def first_since(until: datetime) -> datetime:
    """Where a scope's first digest starts: at the weekday digest before (Friday's, on a Monday)."""
    return until - timedelta(days=3 if until.astimezone(LOCAL_TIME).weekday() == 0 else 1)


def _of(scope: Scope) -> dict[str, Any]:
    return {"site_id": scope.site_id, "team_id": scope.team_id}


async def last_digest(db: AsyncSession, scope: Scope) -> datetime | None:
    """Where the last digest of ``scope`` that was sent (or found nothing) ended."""
    team = MailLog.team_id.is_(None) if scope.team_id is None else MailLog.team_id == scope.team_id
    return await db.scalar(
        select(func.max(MailLog.period_to)).where(
            MailLog.site_id == scope.site_id,
            team,
            MailLog.kind == "digest",
            MailLog.status.in_(("sent", "partly", "empty")),
        )
    )


async def _send(
    settings: Settings, render: Callable[[str], Rendered], recipients: tuple[Recipient, ...]
) -> tuple[str, list[str], str | None]:
    """Send ``render(language)`` to each recipient in their language; returns the status (``sent``,
    ``partly``, ``failed``), the refused recipients, and what went wrong."""
    try:
        words = {language: render(language) for language in {recipient.language for recipient in recipients}}
    except TemplateError as exc:  # a changed template that is broken: the log names it
        return "failed", [], f"the mail template is broken: {type(exc).__name__}: {exc}"[:1000]
    messages = [
        message(words[recipient.language], sender=settings.mail_from or "", to=recipient.address)
        for recipient in recipients
    ]
    try:
        outcomes = await asyncio.to_thread(deliver, settings, messages)
    except (MailNotConfigured, smtplib.SMTPException, OSError) as exc:
        return "failed", [], f"{type(exc).__name__}: {exc}"[:1000]
    refused = [outcome.recipient for outcome in outcomes if outcome.error]
    errors = "; ".join(outcome.error for outcome in outcomes if outcome.error)[:1000] or None
    if refused and len(refused) == len(outcomes):
        return "failed", refused, errors
    return ("partly" if refused else "sent"), refused, errors


async def digest_report_now(db: AsyncSession, scope: Scope, now: datetime) -> Report:
    """The news ``scope``'s digest would report now."""
    since = max(await last_digest(db, scope) or first_since(now), now - MAX_PERIOD)
    return await digest_report(db, scope, since, now)


async def digest_preview(
    db: AsyncSession, scope: Scope, settings: Settings, now: datetime, language: str = "en"
) -> tuple[Report, Rendered]:
    """The digest ``scope`` would get now, in ``language``."""
    report = await digest_report_now(db, scope, now)
    return report, render_digest(report, settings.public_url, language, settings.mail_templates_dir)


async def send_digests(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, now: datetime
) -> list[dict[str, Any]]:
    """Send the digest of every site and team that has digest recipients; returns what was done.

    Raises:
        MailFailed: The relay refused or could not take some digests (all others are sent and logged).
    """
    async with sessionmaker() as db:
        targets = [scope for scope in await scopes(db) if scope.digest]
    done: list[dict[str, Any]] = []
    failed = 0
    for scope in targets:
        async with sessionmaker() as db:
            report = await digest_report_now(db, scope, now)
        # No transaction stays open while the relay takes its time.
        entry = MailLog(**_of(scope), kind="digest", period_from=report.since, period_to=now, counts=report.counts)
        if report.news:

            def digest_words(language: str, report: Report = report) -> Rendered:
                return render_digest(report, settings.public_url, language, settings.mail_templates_dir)

            status, refused, error = await _send(settings, digest_words, scope.digest)
            recipients = [recipient.address for recipient in scope.digest]
            entry.recipients, entry.refused, entry.status, entry.error = recipients, refused, status, error
        else:
            entry.status = "empty"
        async with sessionmaker() as db:
            db.add(entry)
            await db.commit()
        failed += entry.status == "failed"
        done.append({"scope": scope.title, "status": entry.status, "news": report.news})
        log.info("mail.digest", scope=scope.title, status=entry.status, news=report.news, error=entry.error)
    if failed and ready(settings) is None:
        raise MailFailed(f"{failed} digests could not be sent")
    return done


async def send_alerts(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, now: datetime) -> int:
    """Mail the new P1 findings to their scopes' recipients; returns the mails sent.

    Raises:
        MailFailed: The relay refused or could not take some of them; their events stay unmarked.
    """
    async with sessionmaker() as db:
        await db.execute(
            update(FindingEvent)
            .where(FindingEvent.alerted_at.is_(None), FindingEvent.priority == "P1", FindingEvent.at < now - ALERT_AGE)
            .values(alerted_at=now)
        )
        await db.commit()
        due: dict[uuid.UUID, list[int]] = defaultdict(list)
        for site_id, event_id in await db.execute(
            select(FindingEvent.site_id, FindingEvent.id).where(
                FindingEvent.alerted_at.is_(None), FindingEvent.priority == "P1"
            )
        ):
            due[site_id].append(event_id)
        targets = [scope for scope in await scopes(db, list(due)) if scope.alerts] if due else []
    if not due or (ready(settings) is not None and targets):
        return 0  # nothing new, or no relay yet: the events wait (a day at most)

    sent = failed = 0
    for site_id, event_ids in due.items():
        complete = True
        for scope in (scope for scope in targets if scope.site_id == site_id):
            async with sessionmaker() as db:
                report = await alert_report(db, scope, event_ids, now)
            if not report.items:
                continue

            def alert_words(language: str, report: Report = report) -> Rendered:
                return render_alert(report, settings.public_url, language, settings.mail_templates_dir)

            status, refused, error = await _send(settings, alert_words, scope.alerts)
            async with sessionmaker() as db:
                db.add(
                    MailLog(
                        **_of(scope),
                        kind="alert",
                        period_to=now,
                        recipients=[recipient.address for recipient in scope.alerts],
                        refused=refused,
                        counts=report.counts,
                        status=status,
                        error=error,
                    )
                )
                await db.commit()
            log.info("mail.alert", scope=scope.title, status=status, findings=len(report.items), error=error)
            sent += status != "failed"
            complete = complete and status != "failed"
        if complete:
            async with sessionmaker() as db:
                await db.execute(update(FindingEvent).where(FindingEvent.id.in_(event_ids)).values(alerted_at=now))
                await db.commit()
        else:
            failed += 1
    if failed:
        raise MailFailed(f"P1 mails of {failed} sites could not be sent")
    return sent


async def send_test(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, to: str, now: datetime
) -> tuple[str, str | None]:
    """Send a test mail to ``to`` and log it; returns the status (``sent`` or ``failed``) and what went wrong."""
    text = (
        "This is a test of the vulnerability radar's mail settings: the relay took this mail.\n"
        f"Relay {settings.smtp_host}, {settings.smtp_security}; sender {settings.mail_from}.\n"
    )
    page = f"<!doctype html><html><body><pre>{html.escape(text)}</pre></body></html>"
    rendered = Rendered("Vulnerability radar: test mail", text, page)
    status, refused, error = await _send(settings, lambda language: rendered, (Recipient(to),))
    async with sessionmaker() as db:
        db.add(
            MailLog(kind="test", period_to=now, recipients=[to], refused=refused, counts={}, status=status, error=error)
        )
        await db.commit()
    return status, error

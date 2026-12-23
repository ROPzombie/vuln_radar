"""Microsoft Teams: the P1 findings and the weekday digest as cards in one channel.

A Teams channel is a group's choice, as a shared mailbox is a site owner's:
whoever set up the channel's workflow and gave the radar its webhook asked for
the posts. One webhook (``RADAR_TEAMS_WEBHOOK_FILE``, a Docker secret: its URL
carries the signature that lets anyone post) serves every site; each card names
its site. Two kinds of posts, each on its own (decided 2026-10-29):

- **P1 cards**, after each matching and every quarter of an hour, as the P1
  mails (``send.py``): one card per site with the new P1 events not posted yet;
  then the events are marked (``FindingEvent.posted_at``). Events older than a
  day are marked without a card (the digest has them); without a webhook they
  wait for one that long.
- **Digest cards**, weekdays at 07:00 German time: one card per site with the
  news since the site's last digest card (Monday's covers the weekend; a week
  back at most). Nothing new: no card, logged as ``empty``.

The cards are Adaptive Cards (version 1.4, what Teams workflows take), in
English, built from the same report as the mails: the counts, then P1 and P2 by
software entry with the version to update to, a few CVEs each, and links into
the radar. The webhook's answers and failures go to ``teams_post``.
"""

from __future__ import annotations

import json
import re
import uuid
from collections import defaultdict
from collections.abc import Sequence
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

import httpx
import structlog
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import FindingEvent, Site, TeamsPost
from bgk_vuln_radar.notify.recipients import Scope
from bgk_vuln_radar.notify.report import LOCAL_TIME, Report, alert_report, context, digest_report
from bgk_vuln_radar.notify.send import ALERT_AGE, MAX_PERIOD, first_since

log = structlog.get_logger(__name__)

#: Software entries a card lists per priority; the rest are counted, with the link to the radar.
MAX_ENTRIES = 10
#: Vulnerabilities named of one entry.
MAX_PER_ENTRY = 3
#: Teams takes cards of up to 28 KB; a card that would exceed this lists fewer entries.
MAX_BYTES = 24 * 1024
TIMEOUT = 30.0
_NAMES = {
    "P1": "P1 · Critical Priority / Immediate Action",
    "P2": "P2 · High Priority",
    "P3": "P3 · Medium Priority",
    "P4": "P4 · Low Priority / Deferred Action",
}
#: Markdown of Adaptive Cards: these would format a product's name.
_MARKDOWN = re.compile(r"([*_\[\]`\\])")


class TeamsFailed(RuntimeError):
    """A card could not be posted; the job's retry tries again."""


def ready(settings: Settings) -> str | None:
    """Why no card can be posted with ``settings``, or None if one can."""
    return None if settings.teams_webhook else "no Teams webhook is configured (RADAR_TEAMS_WEBHOOK_FILE)"


def _md(text: str) -> str:
    return _MARKDOWN.sub(r"\\\1", text)


def _when(value: datetime) -> str:
    return value.astimezone(LOCAL_TIME).strftime("%a %d %b %Y, %H:%M")


def _text(text: str, **extra: Any) -> dict[str, Any]:
    return {"type": "TextBlock", "text": text, "wrap": True, **extra}


def _entry(entry: dict[str, Any], per_entry: int) -> list[dict[str, Any]]:
    """Two lines for one software entry: what to update, and the first CVEs."""
    cves = entry["count"] if entry["count"] != 1 else None
    about = [f"{cves} CVEs" + (f" ({entry['counts']})" if entry["counts"] else "") if cves else ""]
    if entry["update_to"]:
        advisories = f" ({_md(entry['advisories'])})" if entry["advisories"] else ""
        about.append(f"update to {_md(entry['update_to'])}{advisories}")
    elif entry["no_fix"]:
        about.append("no fix yet")
    if entry["packages"] > 1:
        about.append(f"{entry['packages']} packages")
    if entry["covers"] > 1:
        versions = f", {entry['versions']} versions" if entry["versions"] > 1 else ""
        about.append(f"{entry['covers']} software entries{versions}")
    line = f"**{_md(entry['software'])}** · " + " · ".join(part for part in about if part)
    findings = entry["findings"][:per_entry]
    named = "; ".join(f"[{f['vuln_id']}]({f['link']}) {_md(f['reason'])}" for f in findings)
    more = entry["count"] - len(findings)
    if more > 0:
        named += f"; [and {more} more]({entry['link']})"
    return [_text(f"{line} — [open]({entry['link']})"), _text(named, size="Small", isSubtle=True, spacing="None")]


def card(kind: str, report: Report, public_url: str, *, entries: int = MAX_ENTRIES) -> dict[str, Any]:
    """The Teams message with an Adaptive Card for a ``digest`` or ``alert`` report; within ``MAX_BYTES``."""
    words = context(report, public_url, "en")
    site = words["scope"]["site"]
    if kind == "alert":
        count = words["count"]
        title = f"{site}: {count} new P1 finding{'s' if count != 1 else ''}"
        subtitle = f"Exploited vulnerabilities on this software. Found {_when(report.until)}."
        color = "attention"
    else:
        title = f"{site}: digest, {words['news']} finding{'s' if words['news'] != 1 else ''} with news"
        since = f"since {_when(report.since)} " if report.since else ""
        subtitle = f"What changed {since}up to {_when(report.until)}: new findings, raised ones, fixes available."
        color = "accent"
    counts = " · ".join(
        part
        for part in (words["listed"], words["others"], f"{words['resolved']} resolved" if words["resolved"] else "")
        if part
    )
    body: list[dict[str, Any]] = [
        _text(_md(title), size="Large", weight="Bolder", color=color),
        _text(subtitle, isSubtle=True, spacing="None"),
    ]
    if counts:
        body.append(_text(counts.replace("P1", "**P1**").replace("P2", "**P2**")))
    for section in words["sections"]:
        body.append(_text(_NAMES.get(section["priority"], section["priority"]), weight="Bolder", spacing="Medium"))
        shown = section["entries"][:entries]
        for entry in shown:
            body.extend(_entry(entry, MAX_PER_ENTRY))
        left = len(section["entries"]) - len(shown) + section["more"]
        if left > 0:
            body.append(_text(f"[and {left} more software entries]({words['overview']})", isSubtle=True))
    message = {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "msteams": {"width": "Full"},
                    "body": body,
                    "actions": [{"type": "Action.OpenUrl", "title": "Open in the radar", "url": words["overview"]}],
                },
            }
        ],
    }
    if entries > 1 and len(json.dumps(message)) > MAX_BYTES:
        return card(kind, report, public_url, entries=max(1, entries // 2))
    return message


def sample_card(settings: Settings) -> dict[str, Any]:
    body = [
        _text("Vulnerability radar: test card", size="Large", weight="Bolder", color="accent"),
        _text(f"The webhook took this card. P1 cards and the weekday digest arrive here, from {settings.public_url}."),
    ]
    content = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": body,
    }
    attachment = {"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": content}
    return {"type": "message", "attachments": [attachment]}


async def post(http: httpx.AsyncClient, settings: Settings, message: dict[str, Any]) -> None:
    """Post ``message`` to the webhook.

    Raises:
        TeamsFailed: No webhook, or it did not take the card; the text never holds the URL.
    """
    if (why := ready(settings)) is not None or settings.teams_webhook is None:
        raise TeamsFailed(why or "no Teams webhook")
    url = settings.teams_webhook.get_secret_value()
    host = urlsplit(url).hostname or "the webhook"
    try:
        response = await http.post(url, json=message, timeout=TIMEOUT)
    except httpx.HTTPError as exc:
        raise TeamsFailed(f"{host}: {type(exc).__name__}: {str(exc).replace(url, '<webhook>')}"[:1000]) from exc
    if not response.is_success:  # a workflow answers 202; the older connectors 200
        raise TeamsFailed(f"{host} answered HTTP {response.status_code}: {response.text[:300]}")


async def _sites(db: AsyncSession, site_ids: Sequence[uuid.UUID] | None = None) -> list[Scope]:
    """Every site as a scope of its own (the channel is one for all sites), or those of ``site_ids``."""
    query = select(Site).order_by(Site.slug)
    if site_ids is not None:
        query = query.where(Site.id.in_(list(site_ids)))
    return [Scope(site.id, site.slug, site.name) for site in await db.scalars(query)]


async def last_digest(db: AsyncSession, site_id: uuid.UUID) -> datetime | None:
    """Where the site's last digest card that was posted (or found nothing) ended."""
    return await db.scalar(
        select(func.max(TeamsPost.period_to)).where(
            TeamsPost.site_id == site_id, TeamsPost.kind == "digest", TeamsPost.status.in_(("sent", "empty"))
        )
    )


async def _log(sessionmaker: async_sessionmaker[AsyncSession], entry: TeamsPost) -> None:
    async with sessionmaker() as db:
        db.add(entry)
        await db.commit()


async def _try(http: httpx.AsyncClient, settings: Settings, message: dict[str, Any]) -> tuple[str, str | None]:
    try:
        await post(http, settings, message)
    except TeamsFailed as exc:
        return "failed", str(exc)
    return "sent", None


async def send_digests(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, http: httpx.AsyncClient, now: datetime
) -> list[dict[str, Any]]:
    """Post each site's digest card; returns what was done (nothing without a webhook).

    Raises:
        TeamsFailed: The webhook did not take some cards (the others are posted and logged).
    """
    if ready(settings) is not None:
        return []
    async with sessionmaker() as db:
        sites = await _sites(db)
    done: list[dict[str, Any]] = []
    failed = 0
    for scope in sites:
        async with sessionmaker() as db:
            since = max(await last_digest(db, scope.site_id) or first_since(now), now - MAX_PERIOD)
            report = await digest_report(db, scope, since, now)
        entry = TeamsPost(site_id=scope.site_id, kind="digest", period_from=since, period_to=now, counts=report.counts)
        if report.news:
            entry.status, entry.error = await _try(http, settings, card("digest", report, settings.public_url))
        else:
            entry.status = "empty"
        await _log(sessionmaker, entry)
        failed += entry.status == "failed"
        done.append({"scope": f"Teams: {scope.title}", "status": entry.status, "news": report.news})
        log.info("teams.digest", scope=scope.title, status=entry.status, news=report.news, error=entry.error)
    if failed:
        raise TeamsFailed(f"{failed} digest cards could not be posted")
    return done


async def send_alerts(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, http: httpx.AsyncClient, now: datetime
) -> int:
    """Post a card per site with its new P1 findings; returns the cards posted.

    Raises:
        TeamsFailed: The webhook did not take some of them; their events stay unmarked.
    """
    if ready(settings) is not None:
        return 0  # the events wait for a webhook (a day at most)
    async with sessionmaker() as db:
        await db.execute(
            update(FindingEvent)
            .where(FindingEvent.posted_at.is_(None), FindingEvent.priority == "P1", FindingEvent.at < now - ALERT_AGE)
            .values(posted_at=now)
        )
        await db.commit()
        due: dict[uuid.UUID, list[int]] = defaultdict(list)
        for site_id, event_id in await db.execute(
            select(FindingEvent.site_id, FindingEvent.id).where(
                FindingEvent.posted_at.is_(None), FindingEvent.priority == "P1"
            )
        ):
            due[site_id].append(event_id)
        sites = await _sites(db, list(due)) if due else []
    posted = failed = 0
    for scope in sites:
        event_ids = due[scope.site_id]
        async with sessionmaker() as db:
            report = await alert_report(db, scope, event_ids, now)
        status: str | None = None
        if report.items:
            status, error = await _try(http, settings, card("alert", report, settings.public_url))
            entry = TeamsPost(site_id=scope.site_id, kind="alert", period_to=now, counts=report.counts)
            entry.status, entry.error = status, error
            await _log(sessionmaker, entry)
            log.info("teams.alert", scope=scope.title, status=status, findings=len(report.items), error=error)
        if status == "failed":
            failed += 1
            continue
        posted += status == "sent"
        async with sessionmaker() as db:  # posted, or nothing left to post (triaged meanwhile)
            await db.execute(update(FindingEvent).where(FindingEvent.id.in_(event_ids)).values(posted_at=now))
            await db.commit()
    if failed:
        raise TeamsFailed(f"P1 cards of {failed} sites could not be posted")
    return posted


async def send_test(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, http: httpx.AsyncClient, now: datetime
) -> tuple[str, str | None]:
    """Post a test card and log it; returns the status (``sent`` or ``failed``) and what went wrong."""
    status, error = await _try(http, settings, sample_card(settings))
    await _log(sessionmaker, TeamsPost(kind="test", period_to=now, counts={}, status=status, error=error))
    return status, error

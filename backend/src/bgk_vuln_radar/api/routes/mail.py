"""E-mail: each user's own choice, the digest preview, and the log of what was sent.

Mail is opt-in: a user chooses the digest and the P1 mails for the sites and
teams they may see, to their own address; a site's owners add shared
mailboxes on the site and its teams (``PATCH`` of either). Sending runs on
worker-egress (``notify/``); the API only stores the choices and shows what a
digest would say.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from jinja2 import TemplateError
from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.api.deps import AppSettings, Auth, AuthContext, DbSession, SiteAccess, audit_context, site_access
from bgk_vuln_radar.core import audit
from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import MailLog, MailSubscription, Site, Team
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.notify.mail import ready
from bgk_vuln_radar.notify.news import Reader
from bgk_vuln_radar.notify.news import preview as news_preview
from bgk_vuln_radar.notify.recipients import Recipient, Scope
from bgk_vuln_radar.notify.send import digest_preview
from bgk_vuln_radar.schemas.common import MailLanguage
from bgk_vuln_radar.schemas.mail import (
    MailChoice,
    MailLanguageChoice,
    MailLogOut,
    MailPreviewOut,
    MailScopeOut,
    MailSettingsOut,
    NewsMailChoice,
)

router = APIRouter(tags=["mail"])

Visitor = Annotated[SiteAccess, Depends(site_access("viewer", teams=True))]
Owner = Annotated[SiteAccess, Depends(site_access("owner"))]
MAX_LOG = 200


async def _allowed(db: AsyncSession, auth: AuthContext) -> list[tuple[Site, Team | None]]:
    """The sites and teams the caller may get mail for: whole sites they have a role in, and teams."""
    query = select(Site).where(Site.archived.is_(False)).order_by(Site.name)
    if not auth.user.is_admin:
        query = query.where(Site.id.in_(set(auth.site_roles) | set(auth.team_roles)))
    sites = list(await db.scalars(query))
    teams = await db.scalars(select(Team).where(Team.site_id.in_([s.id for s in sites])).order_by(Team.name))
    by_site: dict[uuid.UUID, list[Team]] = {}
    for team in teams:
        by_site.setdefault(team.site_id, []).append(team)
    allowed: list[tuple[Site, Team | None]] = []
    for site in sites:
        whole = auth.role_in(site.id) is not None
        if whole:
            allowed.append((site, None))
        mine = auth.teams_in(site.id)
        allowed += [(site, team) for team in by_site.get(site.id, []) if whole or team.id in mine]
    return allowed


async def _settings_out(db: AsyncSession, auth: AuthContext, relay: bool) -> MailSettingsOut:
    chosen = {
        (s.site_id, s.team_id): s
        for s in await db.scalars(select(MailSubscription).where(MailSubscription.user_id == auth.user.id))
    }
    scopes = []
    for site, team in await _allowed(db, auth):
        choice = chosen.get((site.id, team.id if team else None))
        scopes.append(
            MailScopeOut(
                site=site.slug,
                site_name=site.name,
                team=team.slug if team else None,
                team_name=team.name if team else None,
                digest=choice.digest if choice else False,
                alerts=choice.alerts if choice else False,
            )
        )
    language = "de" if auth.user.mail_language == "de" else "en"
    return MailSettingsOut(email=auth.user.email, relay=relay, language=language, scopes=scopes)


def _with_news(out: MailSettingsOut, auth: AuthContext, settings: Settings) -> MailSettingsOut:
    return out.model_copy(update={"news": auth.user.news_mail, "news_hours": settings.news_mail_hours})


@router.get("/api/me/mail")
async def my_mail(auth: Auth, db: DbSession, settings: AppSettings) -> MailSettingsOut:
    """The caller's mail: their address, and their choice for each site and team they may see."""
    return _with_news(await _settings_out(db, auth, ready(settings) is None), auth, settings)


@router.put("/api/me/mail")
async def choose_mail(
    body: MailChoice, request: Request, auth: Auth, db: DbSession, settings: AppSettings
) -> MailSettingsOut:
    """Switch the digest and the P1 mails of a site or team on or off for the caller."""
    found = [
        (site, team)
        for site, team in await _allowed(db, auth)
        if site.slug == body.site and (team.slug if team else None) == body.team
    ]
    if not found:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such site or team, or not one of yours")
    site, team = found[0]
    team_id = team.id if team else None
    if body.digest or body.alerts:
        insert = pg_insert(MailSubscription).values(
            user_id=auth.user.id, site_id=site.id, team_id=team_id, digest=body.digest, alerts=body.alerts
        )
        await db.execute(
            insert.on_conflict_do_update(
                index_elements=[MailSubscription.user_id, MailSubscription.site_id, MailSubscription.team_id],
                set_={"digest": body.digest, "alerts": body.alerts},
            )
        )
    else:
        same_team = MailSubscription.team_id.is_(None) if team_id is None else MailSubscription.team_id == team_id
        await db.execute(
            delete(MailSubscription).where(
                MailSubscription.user_id == auth.user.id, MailSubscription.site_id == site.id, same_team
            )
        )
    audit.record(
        db,
        "mail.choose",
        actor=auth.user,
        context=audit_context(request),
        target_type="site",
        target_id=site.id,
        site_id=site.id,
        details={"team": body.team, "digest": body.digest, "alerts": body.alerts},
    )
    await db.commit()
    return _with_news(await _settings_out(db, auth, ready(settings) is None), auth, settings)


@router.put("/api/me/mail/language")
async def choose_mail_language(
    body: MailLanguageChoice, auth: Auth, db: DbSession, settings: AppSettings
) -> MailSettingsOut:
    """The language of the caller's mails: English or German."""
    auth.user.mail_language = body.language
    await db.commit()
    return _with_news(await _settings_out(db, auth, ready(settings) is None), auth, settings)


@router.put("/api/me/mail/news")
async def choose_news_mail(
    body: NewsMailChoice, request: Request, auth: Auth, db: DbSession, settings: AppSettings
) -> MailSettingsOut:
    """Switch the mail about new announcements of the News page on or off for the caller."""
    auth.user.news_mail = body.news
    audit.record(
        db,
        "mail.news",
        actor=auth.user,
        context=audit_context(request),
        target_type="user",
        target_id=auth.user.id,
        details={"news": body.news},
    )
    await db.commit()
    return _with_news(await _settings_out(db, auth, ready(settings) is None), auth, settings)


@router.get("/api/me/mail/news/preview")
async def preview_news_mail(
    auth: Auth, db: DbSession, settings: AppSettings, hours: Annotated[int, Query(ge=1, le=24 * 7)] = 24
) -> MailPreviewOut:
    """The mail about the announcements of the last ``hours`` as the caller would get it, were they all new:
    with their own findings, and a story only where their software carries its name."""
    now = utcnow()
    language = "de" if auth.user.mail_language == "de" else "en"
    reader = Reader(Recipient(auth.user.email or "", language), auth, auth.user.is_admin, True)
    try:
        count, rendered = await news_preview(db, reader, settings, now, hours)
    except TemplateError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"the mail template is broken: {type(exc).__name__}: {exc}"
        ) from exc
    return MailPreviewOut(
        subject=rendered.subject if rendered else "",
        text=rendered.text if rendered else "",
        news=count,
        period_from=now - timedelta(hours=hours),
        period_to=now,
    )


@router.get("/api/sites/{slug}/mail/preview")
async def preview_digest(
    access: Visitor,
    db: DbSession,
    settings: AppSettings,
    team: Annotated[str | None, Query()] = None,
    language: Annotated[MailLanguage | None, Query()] = None,
) -> MailPreviewOut:
    """The digest of the site, or of one of its teams, as it would go out now (in the caller's language)."""
    named: Team | None = None
    if team is None:
        if not access.whole_site:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "the whole site's digest needs a role in the site")
    else:
        named = await db.scalar(select(Team).where(Team.site_id == access.site.id, Team.slug == team))
        if named is None or not (access.whole_site or named.id in access.team_roles):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such team")
    scope = Scope(
        access.site.id, access.site.slug, access.site.name, named.id if named else None, named.name if named else None
    )
    words = language or access.auth.user.mail_language
    try:
        report, rendered = await digest_preview(db, scope, settings, utcnow(), words)
    except TemplateError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"the mail template is broken: {type(exc).__name__}: {exc}"
        ) from exc
    return MailPreviewOut(
        subject=rendered.subject,
        text=rendered.text,
        news=report.news,
        period_from=report.since,
        period_to=report.until,
    )


@router.get("/api/sites/{slug}/mail/log")
async def mail_log(
    access: Owner, db: DbSession, limit: Annotated[int, Query(ge=1, le=MAX_LOG)] = 50
) -> list[MailLogOut]:
    """The latest digests and P1 mails of the site and its teams, with how sending went (owners)."""
    teams = {t.id: t.slug for t in await db.scalars(select(Team).where(Team.site_id == access.site.id))}
    rows = await db.scalars(
        select(MailLog).where(MailLog.site_id == access.site.id).order_by(MailLog.created_at.desc()).limit(limit)
    )
    return [
        MailLogOut(
            id=row.id,
            team=teams.get(row.team_id) if row.team_id else None,
            kind=row.kind,
            period_from=row.period_from,
            period_to=row.period_to,
            recipients=row.recipients,
            refused=row.refused,
            counts=row.counts,
            status=row.status,
            error=row.error,
            created_at=row.created_at,
        )
        for row in rows
    ]

"""Who gets the mails of a site or a team: its shared mailboxes, and the users who asked for them.

A subscription counts only while its user is active, has an address and may
still see what it covers: the whole site with a role in it, a team as a member
of it or with a role in its site; admins see everything. Someone who loses the
access gets no more mail, without anyone having to remember the subscription.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Collection
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.models import AppUser, MailSubscription, Site, SiteMember, Team, TeamMember


@dataclass(frozen=True, slots=True)
class Recipient:
    address: str
    #: ``en`` or ``de``: the user's choice, or the site's or team's for its shared mailboxes.
    language: str = "en"


@dataclass(frozen=True, slots=True)
class Scope:
    """A site, or one of its teams (its software only), with the recipients of each kind of mail."""

    site_id: uuid.UUID
    site_slug: str
    site_name: str
    team_id: uuid.UUID | None = None
    team_name: str | None = None
    digest: tuple[Recipient, ...] = ()
    alerts: tuple[Recipient, ...] = ()

    @property
    def title(self) -> str:
        """``BGA``, or ``BGA / Windows clients`` for a team."""
        return f"{self.site_name} / {self.team_name}" if self.team_name else self.site_name


def _unique(recipients: list[Recipient]) -> tuple[Recipient, ...]:
    """Each address once, whatever its case; a user's own choice of language before a mailbox's."""
    found: dict[str, Recipient] = {}
    for recipient in recipients:
        found.setdefault(recipient.address.strip().lower(), Recipient(recipient.address.strip(), recipient.language))
    return tuple(found.values())


async def scopes(db: AsyncSession, site_ids: Collection[uuid.UUID] | None = None) -> list[Scope]:
    """The sites and teams that have recipients, of every site that is not archived (or of ``site_ids``)."""
    query = select(Site).where(Site.archived.is_(False))
    if site_ids is not None:
        query = query.where(Site.id.in_(list(site_ids)))
    sites = {site.id: site for site in await db.scalars(query)}
    if not sites:
        return []
    teams = {team.id: team for team in await db.scalars(select(Team).where(Team.site_id.in_(list(sites))))}
    site_roles = {(user, site) for user, site in await db.execute(select(SiteMember.user_id, SiteMember.site_id))}
    team_roles = {(user, team) for user, team in await db.execute(select(TeamMember.user_id, TeamMember.team_id))}

    digest: dict[tuple[uuid.UUID, uuid.UUID | None], list[Recipient]] = defaultdict(list)
    alerts: dict[tuple[uuid.UUID, uuid.UUID | None], list[Recipient]] = defaultdict(list)
    subscribed = await db.execute(
        select(MailSubscription, AppUser)
        .join(AppUser, AppUser.id == MailSubscription.user_id)
        .where(MailSubscription.site_id.in_(list(sites)))
    )
    for subscription, user in subscribed:
        if not user.is_active or not user.email:
            continue
        if subscription.team_id is not None and subscription.team_id not in teams:
            continue
        allowed = (
            user.is_admin
            or (user.id, subscription.site_id) in site_roles
            or (subscription.team_id is not None and (user.id, subscription.team_id) in team_roles)
        )
        if not allowed:
            continue
        key = (subscription.site_id, subscription.team_id)
        if subscription.digest:
            digest[key].append(Recipient(user.email, user.mail_language))
        if subscription.alerts:
            alerts[key].append(Recipient(user.email, user.mail_language))
    for site in sites.values():
        shared = [Recipient(address, site.mail_language) for address in site.mailboxes]
        digest[(site.id, None)] += shared
        alerts[(site.id, None)] += shared
    for team in teams.values():
        shared = [Recipient(address, team.mail_language) for address in team.mailboxes]
        digest[(team.site_id, team.id)] += shared
        alerts[(team.site_id, team.id)] += shared

    found = []
    for site_id, team_id in sorted(set(digest) | set(alerts), key=lambda key: (str(key[0]), str(key[1] or ""))):
        to_digest, to_alert = _unique(digest[(site_id, team_id)]), _unique(alerts[(site_id, team_id)])
        if not to_digest and not to_alert:
            continue
        site = sites[site_id]
        named = teams.get(team_id) if team_id else None
        found.append(Scope(site.id, site.slug, site.name, team_id, named.name if named else None, to_digest, to_alert))
    return found

"""Roles: the site and team role ladder and the mapping from IdP groups to grants."""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

import structlog
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.models import AppUser, Site, SiteMember, Team, TeamMember

log = structlog.get_logger(__name__)

#: Higher number, more rights. Each role includes the ones below it. Teams use
#: the lower two.
ROLE_RANK = {"viewer": 1, "analyst": 2, "owner": 3}


def higher_role(a: str | None, b: str | None) -> str | None:
    if a is None:
        return b
    if b is None:
        return a
    return a if ROLE_RANK[a] >= ROLE_RANK[b] else b


def highest_role(roles: Iterable[str | None]) -> str | None:
    result: str | None = None
    for role in roles:
        result = higher_role(result, role)
    return result


@dataclass(frozen=True, slots=True)
class GroupGrants:
    """What a user's IdP groups grant."""

    is_admin: bool = False
    #: Highest role per site slug.
    sites: dict[str, str] = field(default_factory=dict)
    #: Highest role per (site slug, team slug).
    teams: dict[tuple[str, str], str] = field(default_factory=dict)


def resolve_group_grants(groups: Iterable[object], group_map: Mapping[str, str]) -> GroupGrants:
    """Turn the IdP groups of a user into grants.

    Args:
        groups: Values of the configured groups claim; non-strings are ignored.
        group_map: ``Settings.oidc_group_map`` (already validated).
    """
    is_admin = False
    sites: dict[str, str] = {}
    teams: dict[tuple[str, str], str] = {}
    for group in groups:
        if not isinstance(group, str):
            continue
        grant = group_map.get(group)
        if grant is None:
            continue
        if grant == "admin":
            is_admin = True
        elif grant.startswith("site:"):
            _, slug, role = grant.split(":")
            sites[slug] = higher_role(sites.get(slug), role) or role
        else:  # team:<site>:<team>:<role>
            _, site_slug, team_slug, role = grant.split(":")
            key = (site_slug, team_slug)
            teams[key] = higher_role(teams.get(key), role) or role
    return GroupGrants(is_admin, sites, teams)


def effective_roles(rows: Iterable[tuple[uuid.UUID, str]]) -> dict[uuid.UUID, str]:
    """Highest role per site (or team) from (id, role) rows of any source."""
    result: dict[uuid.UUID, str] = {}
    for key, role in rows:
        result[key] = higher_role(result.get(key), role) or role
    return result


async def load_site_roles(db: AsyncSession, user_id: uuid.UUID) -> dict[uuid.UUID, str]:
    rows = await db.execute(
        select(SiteMember.site_id, SiteMember.role)
        .join(Site, Site.id == SiteMember.site_id)
        .where(SiteMember.user_id == user_id, Site.archived.is_(False))
    )
    return effective_roles((site_id, role) for site_id, role in rows)


async def load_team_roles(db: AsyncSession, user_id: uuid.UUID) -> dict[uuid.UUID, dict[uuid.UUID, str]]:
    """The user's role per team, grouped by the team's (non-archived) site."""
    rows = await db.execute(
        select(Team.site_id, TeamMember.team_id, TeamMember.role)
        .join(Team, Team.id == TeamMember.team_id)
        .join(Site, Site.id == Team.site_id)
        .where(TeamMember.user_id == user_id, Site.archived.is_(False))
    )
    by_site: dict[uuid.UUID, list[tuple[uuid.UUID, str]]] = {}
    for site_id, team_id, role in rows:
        by_site.setdefault(site_id, []).append((team_id, role))
    return {site_id: effective_roles(teams) for site_id, teams in by_site.items()}


async def sync_oidc_memberships(db: AsyncSession, user: AppUser, grants: GroupGrants) -> None:
    """Replace the user's IdP-granted site and team roles with ``grants``.

    Manually granted roles are left alone. Sites and teams that do not exist
    (yet) are skipped and logged.
    """
    await db.execute(delete(SiteMember).where(SiteMember.user_id == user.id, SiteMember.source == "oidc"))
    await db.execute(delete(TeamMember).where(TeamMember.user_id == user.id, TeamMember.source == "oidc"))
    if grants.sites:
        site_rows = await db.execute(select(Site.slug, Site.id).where(Site.slug.in_(grants.sites)))
        sites = {slug: site_id for slug, site_id in site_rows}
        for slug, role in grants.sites.items():
            site_id = sites.get(slug)
            if site_id is None:
                log.warning("oidc.group_map.unknown_site", slug=slug)
                continue
            db.add(SiteMember(site_id=site_id, user_id=user.id, source="oidc", role=role))
    if grants.teams:
        team_rows = await db.execute(
            select(Site.slug, Team.slug, Team.id)
            .join(Team, Team.site_id == Site.id)
            .where(Site.slug.in_({site_slug for site_slug, _ in grants.teams}))
        )
        teams = {(site_slug, team_slug): team_id for site_slug, team_slug, team_id in team_rows}
        for (site_slug, team_slug), role in grants.teams.items():
            team_id = teams.get((site_slug, team_slug))
            if team_id is None:
                log.warning("oidc.group_map.unknown_team", site=site_slug, team=team_slug)
                continue
            db.add(TeamMember(team_id=team_id, user_id=user.id, source="oidc", role=role))

"""Teams of a site and their members.

Site owners and admins manage a site's teams. People with a role in the whole
site see all of its teams; people who are in the site's teams only see their
own, and other teams answer 404 for them.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.api.deps import DbSession, SiteAccess, audit_context, site_access
from bgk_vuln_radar.auth.roles import higher_role
from bgk_vuln_radar.core import audit
from bgk_vuln_radar.inventory.catalog import groups_within, load_group_sets
from bgk_vuln_radar.models import AppUser, SiteRapid7Group, Team, TeamMember, TeamRapid7Group
from bgk_vuln_radar.schemas.inventory import GroupSelection
from bgk_vuln_radar.schemas.teams import TeamCreate, TeamMemberOut, TeamMemberUpdate, TeamOut, TeamRoleOut, TeamUpdate

router = APIRouter(prefix="/api/sites/{slug}/teams", tags=["teams"])

# Team members get in too; every route below limits them to their own teams.
Visitor = Annotated[SiteAccess, Depends(site_access("viewer", teams=True))]
Owner = Annotated[SiteAccess, Depends(site_access("owner"))]


async def teams_by_site(
    db: AsyncSession, team_roles: Mapping[uuid.UUID, Mapping[uuid.UUID, str]]
) -> dict[uuid.UUID, list[TeamRoleOut]]:
    """Team roles (per site, per team id) with the teams' names, per site id and sorted by name."""
    roles = {team_id: role for teams in team_roles.values() for team_id, role in teams.items()}
    if not roles:
        return {}
    result: dict[uuid.UUID, list[TeamRoleOut]] = {}
    for team in (await db.scalars(select(Team).where(Team.id.in_(list(roles))).order_by(Team.name))).all():
        result.setdefault(team.site_id, []).append(
            TeamRoleOut.model_validate({"slug": team.slug, "name": team.name, "role": roles[team.id]})
        )
    return result


async def _get_team(db: AsyncSession, access: SiteAccess, team_slug: str) -> Team:
    team = await db.scalar(select(Team).where(Team.site_id == access.site.id, Team.slug == team_slug))
    # Another team answers like a missing one for someone who is here through teams only.
    if team is None or not (access.whole_site or team.id in access.team_roles):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such team")
    return team


async def _member_counts(db: AsyncSession, team_ids: list[uuid.UUID]) -> dict[uuid.UUID, int]:
    if not team_ids:
        return {}
    rows = await db.execute(
        select(TeamMember.team_id, func.count(TeamMember.user_id.distinct()))
        .where(TeamMember.team_id.in_(team_ids))
        .group_by(TeamMember.team_id)
    )
    return {team_id: count for team_id, count in rows}


async def _team_groups(db: AsyncSession, team_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[str]]:
    groups: dict[uuid.UUID, list[str]] = {}
    if team_ids:
        rows = await db.execute(
            select(TeamRapid7Group.team_id, TeamRapid7Group.group_name)
            .where(TeamRapid7Group.team_id.in_(team_ids))
            .order_by(TeamRapid7Group.group_name)
        )
        for team_id, group in rows:
            groups.setdefault(team_id, []).append(group)
    return groups


async def _out(db: AsyncSession, team: Team, access: SiteAccess) -> TeamOut:
    counts = await _member_counts(db, [team.id])
    groups = await _team_groups(db, [team.id])
    return _team_out(team, counts.get(team.id, 0), access.team_roles.get(team.id), groups.get(team.id, []))


def _team_out(team: Team, member_count: int, role: str | None, rapid7_groups: list[str]) -> TeamOut:
    return TeamOut.model_validate(
        {
            "id": team.id,
            "slug": team.slug,
            "name": team.name,
            "description": team.description,
            "created_at": team.created_at,
            "member_count": member_count,
            "role": role,
            "rapid7_groups": rapid7_groups,
            "mailboxes": team.mailboxes,
            "mail_language": team.mail_language,
        }
    )


@router.get("")
async def list_teams(access: Visitor, db: DbSession) -> list[TeamOut]:
    """The site's teams; someone who is here through teams only gets their own."""
    query = select(Team).where(Team.site_id == access.site.id).order_by(Team.name)
    if not access.whole_site:
        query = query.where(Team.id.in_(list(access.team_roles)))
    teams = (await db.scalars(query)).all()
    counts = await _member_counts(db, [team.id for team in teams])
    groups = await _team_groups(db, [team.id for team in teams])
    return [
        _team_out(team, counts.get(team.id, 0), access.team_roles.get(team.id), groups.get(team.id, []))
        for team in teams
    ]


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_team(body: TeamCreate, request: Request, access: Owner, db: DbSession) -> TeamOut:
    if await db.scalar(select(Team.id).where(Team.site_id == access.site.id, Team.slug == body.slug)):
        raise HTTPException(status.HTTP_409_CONFLICT, "a team with this slug exists in this site")
    team = Team(site_id=access.site.id, slug=body.slug, name=body.name, description=body.description)
    db.add(team)
    await db.flush()
    audit.record(
        db,
        "team.create",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="team",
        target_id=team.id,
        site_id=access.site.id,
        details={"slug": body.slug, "name": body.name},
    )
    await db.commit()
    return _team_out(team, 0, None, [])


@router.get("/{team_slug}")
async def get_team(team_slug: str, access: Visitor, db: DbSession) -> TeamOut:
    return await _out(db, await _get_team(db, access, team_slug), access)


@router.patch("/{team_slug}")
async def update_team(team_slug: str, body: TeamUpdate, request: Request, access: Owner, db: DbSession) -> TeamOut:
    team = await _get_team(db, access, team_slug)
    changes = body.model_dump(exclude_unset=True, exclude_none=True)
    for field, value in changes.items():
        setattr(team, field, value)
    audit.record(
        db,
        "team.update",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="team",
        target_id=team.id,
        site_id=access.site.id,
        details={"team": team.slug, **changes},
    )
    await db.commit()
    return await _out(db, team, access)


@router.delete("/{team_slug}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_team(team_slug: str, request: Request, access: Owner, db: DbSession) -> Response:
    """Delete a team with its memberships. IdP groups that still grant it are skipped at sign-in."""
    team = await _get_team(db, access, team_slug)
    audit.record(
        db,
        "team.delete",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="team",
        target_id=team.id,
        site_id=access.site.id,
        details={"slug": team.slug, "name": team.name},
    )
    await db.delete(team)
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.put("/{team_slug}/rapid7")
async def set_team_rapid7(
    team_slug: str, body: GroupSelection, request: Request, access: Owner, db: DbSession
) -> TeamOut:
    """Choose the asset groups whose machines' software the team owns. Takes effect at the next import.

    Only groups found on the site's own machines can be chosen (groups the team
    already has may stay), so owners never see other sites' groups.
    """
    team = await _get_team(db, access, team_slug)
    site_groups = await db.scalars(select(SiteRapid7Group.group_name).where(SiteRapid7Group.site_id == access.site.id))
    allowed = set(groups_within(await load_group_sets(db), set(site_groups.all())))
    allowed |= set((await _team_groups(db, [team.id])).get(team.id, []))
    wanted = sorted(set(body.groups))
    unknown = [group for group in wanted if group not in allowed]
    if unknown:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"not found on this site's machines: {', '.join(unknown)}"
        )
    await db.execute(delete(TeamRapid7Group).where(TeamRapid7Group.team_id == team.id))
    for group in wanted:
        db.add(TeamRapid7Group(team_id=team.id, group_name=group))
    audit.record(
        db,
        "team.rapid7_groups",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="team",
        target_id=team.id,
        site_id=access.site.id,
        details={"team": team.slug, "groups": wanted},
    )
    await db.commit()
    return await _out(db, team, access)


async def _member(db: AsyncSession, team_id: uuid.UUID, user: AppUser) -> TeamMemberOut | None:
    rows = (
        await db.scalars(select(TeamMember).where(TeamMember.team_id == team_id, TeamMember.user_id == user.id))
    ).all()
    if not rows:
        return None
    by_source = {row.source: row.role for row in rows}
    manual, oidc = by_source.get("manual"), by_source.get("oidc")
    return TeamMemberOut.model_validate(
        {
            "user_id": user.id,
            "display_name": user.display_name,
            "email": user.email,
            "role": higher_role(manual, oidc),
            "manual_role": manual,
            "oidc_role": oidc,
        }
    )


@router.get("/{team_slug}/members")
async def list_team_members(team_slug: str, access: Owner, db: DbSession) -> list[TeamMemberOut]:
    team = await _get_team(db, access, team_slug)
    users = (
        await db.scalars(
            select(AppUser)
            .join(TeamMember, TeamMember.user_id == AppUser.id)
            .where(TeamMember.team_id == team.id)
            .distinct()
            .order_by(AppUser.display_name)
        )
    ).all()
    members = [await _member(db, team.id, user) for user in users]
    return [m for m in members if m is not None]


@router.put("/{team_slug}/members/{user_id}")
async def set_team_member(
    team_slug: str, user_id: uuid.UUID, body: TeamMemberUpdate, request: Request, access: Owner, db: DbSession
) -> TeamMemberOut:
    """Grant a team role by hand. Roles from IdP groups are managed in the IdP."""
    team = await _get_team(db, access, team_slug)
    user = await db.get(AppUser, user_id)
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such active user")
    membership = await db.get(TeamMember, (team.id, user.id, "manual"))
    if membership is None:
        db.add(TeamMember(team_id=team.id, user_id=user.id, source="manual", role=body.role))
    else:
        membership.role = body.role
    audit.record(
        db,
        "team.member.set",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="user",
        target_id=user.id,
        site_id=access.site.id,
        details={"team": team.slug, "role": body.role, "user": user.display_name},
    )
    await db.commit()
    member = await _member(db, team.id, user)
    if member is None:  # cannot happen: the membership was just committed
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "membership not stored")
    return member


@router.delete("/{team_slug}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_team_member(
    team_slug: str, user_id: uuid.UUID, request: Request, access: Owner, db: DbSession
) -> Response:
    """Remove a manually granted team role (an IdP-granted one stays until the IdP group changes)."""
    team = await _get_team(db, access, team_slug)
    membership = await db.get(TeamMember, (team.id, user_id, "manual"))
    if membership is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no manually granted role for this user")
    await db.delete(membership)
    audit.record(
        db,
        "team.member.remove",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="user",
        target_id=user_id,
        site_id=access.site.id,
        details={"team": team.slug},
    )
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)

"""Sites and their members.

Members see their own sites, and so do members of a site's teams; admins
create sites, see and manage all of them (see :func:`site_access`), and delete
them.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.api.deps import AdminAuth, Auth, DbSession, SiteAccess, audit_context, site_access
from bgk_vuln_radar.api.routes.teams import teams_by_site
from bgk_vuln_radar.auth.roles import effective_roles, higher_role
from bgk_vuln_radar.core import audit
from bgk_vuln_radar.models import AppUser, Finding, Site, SiteMember, Software, Team, TeamMember
from bgk_vuln_radar.schemas.sites import MemberOut, MemberUpdate, PersonOut, SiteCreate, SiteOut, SiteUpdate
from bgk_vuln_radar.schemas.teams import TeamRoleOut

router = APIRouter(prefix="/api/sites", tags=["sites"])

# A site's name and description are shown to the members of its teams too.
Visitor = Annotated[SiteAccess, Depends(site_access("viewer", teams=True))]
Owner = Annotated[SiteAccess, Depends(site_access("owner"))]


async def _access_out(db: AsyncSession, access: SiteAccess) -> SiteOut:
    teams = await teams_by_site(db, {access.site.id: access.team_roles})
    return _out(access.site, access.role, teams.get(access.site.id, []))


def _out(site: Site, role: str | None, teams: list[TeamRoleOut]) -> SiteOut:
    return SiteOut.model_validate(
        {
            "id": site.id,
            "slug": site.slug,
            "name": site.name,
            "description": site.description,
            "archived": site.archived,
            "created_at": site.created_at,
            "mailboxes": site.mailboxes,
            "mail_language": site.mail_language,
            "role": role,
            "teams": teams,
        }
    )


@router.get("")
async def list_sites(auth: Auth, db: DbSession, include_archived: bool = False) -> list[SiteOut]:
    """Sites the caller has a role in, or a team in; admins get all, as owners."""
    query = select(Site).order_by(Site.name)
    if not include_archived or not auth.user.is_admin:
        query = query.where(Site.archived.is_(False))
    if not auth.user.is_admin:
        visible = set(auth.site_roles) | set(auth.team_roles)
        if not visible:
            return []
        query = query.where(Site.id.in_(visible))
    teams = await teams_by_site(db, auth.team_roles)
    sites = (await db.scalars(query)).all()
    return [_out(site, auth.role_in(site.id), teams.get(site.id, [])) for site in sites]


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_site(body: SiteCreate, request: Request, auth: AdminAuth, db: DbSession) -> SiteOut:
    if await db.scalar(select(Site.id).where(Site.slug == body.slug)):
        raise HTTPException(status.HTTP_409_CONFLICT, "a site with this slug exists")
    site = Site(slug=body.slug, name=body.name, description=body.description)
    db.add(site)
    await db.flush()
    audit.record(
        db,
        "site.create",
        actor=auth.user,
        context=audit_context(request),
        target_type="site",
        target_id=site.id,
        site_id=site.id,
        details={"slug": body.slug, "name": body.name},
    )
    await db.commit()
    return _out(site, "owner", [])


@router.get("/{slug}")
async def get_site(access: Visitor, db: DbSession) -> SiteOut:
    return await _access_out(db, access)


@router.patch("/{slug}")
async def update_site(body: SiteUpdate, request: Request, access: Owner, db: DbSession) -> SiteOut:
    changes = body.model_dump(exclude_unset=True, exclude_none=True)
    if "archived" in changes and not access.auth.user.is_admin:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "only admins archive sites")
    for field, value in changes.items():
        setattr(access.site, field, value)
    audit.record(
        db,
        "site.update",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="site",
        target_id=access.site.id,
        site_id=access.site.id,
        details=changes,
    )
    await db.commit()
    return await _access_out(db, access)


@router.delete("/{slug}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_site(request: Request, access: Owner, db: DbSession) -> Response:
    """Delete a site and everything of it: teams, members, software, findings, Rapid7 asset groups and
    detections. The audit log keeps its entries. Admins only."""
    if not access.auth.user.is_admin:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "only admins delete sites")
    site = access.site
    software = await db.scalar(select(func.count()).where(Software.site_id == site.id))
    findings = await db.scalar(select(func.count()).where(Finding.site_id == site.id))
    audit.record(
        db,
        "site.delete",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="site",
        target_id=site.id,
        site_id=site.id,
        details={"slug": site.slug, "name": site.name, "software": software, "findings": findings},
    )
    # The database deletes what belongs to the site (ON DELETE CASCADE).
    await db.execute(delete(Site).where(Site.id == site.id))
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


async def _member(db: DbSession, site_id: uuid.UUID, user: AppUser) -> MemberOut | None:
    rows = (
        await db.scalars(select(SiteMember).where(SiteMember.site_id == site_id, SiteMember.user_id == user.id))
    ).all()
    if not rows:
        return None
    by_source = {row.source: row.role for row in rows}
    manual, oidc = by_source.get("manual"), by_source.get("oidc")
    return MemberOut.model_validate(
        {
            "user_id": user.id,
            "display_name": user.display_name,
            "email": user.email,
            "role": higher_role(manual, oidc),
            "manual_role": manual,
            "oidc_role": oidc,
        }
    )


@router.get("/{slug}/people")
async def list_people(access: Owner, db: DbSession) -> list[PersonOut]:
    """Everyone active with a role in the site or in one of its teams: whom owners can put into teams."""
    site_rows = await db.execute(
        select(SiteMember.user_id, SiteMember.role).where(SiteMember.site_id == access.site.id)
    )
    site_roles = effective_roles((user_id, role) for user_id, role in site_rows)
    team_rows = await db.execute(
        select(TeamMember.user_id, TeamMember.team_id, TeamMember.role)
        .join(Team, Team.id == TeamMember.team_id)
        .where(Team.site_id == access.site.id)
    )
    team_roles: dict[uuid.UUID, dict[uuid.UUID, str]] = {}
    for user_id, team_id, role in team_rows:
        roles = team_roles.setdefault(user_id, {})
        roles[team_id] = higher_role(roles.get(team_id), role) or role
    user_ids = set(site_roles) | set(team_roles)
    if not user_ids:
        return []
    users = (
        await db.scalars(
            select(AppUser).where(AppUser.id.in_(user_ids), AppUser.is_active.is_(True)).order_by(AppUser.display_name)
        )
    ).all()
    teams = (await db.scalars(select(Team).where(Team.site_id == access.site.id).order_by(Team.name))).all()
    return [
        PersonOut.model_validate(
            {
                "user_id": user.id,
                "display_name": user.display_name,
                "email": user.email,
                "role": site_roles.get(user.id),
                "teams": [
                    {"slug": team.slug, "name": team.name, "role": team_role}
                    for team in teams
                    if (team_role := team_roles.get(user.id, {}).get(team.id))
                ],
            }
        )
        for user in users
    ]


@router.get("/{slug}/members")
async def list_members(access: Owner, db: DbSession) -> list[MemberOut]:
    users = (
        await db.scalars(
            select(AppUser)
            .join(SiteMember, SiteMember.user_id == AppUser.id)
            .where(SiteMember.site_id == access.site.id)
            .distinct()
            .order_by(AppUser.display_name)
        )
    ).all()
    members = [await _member(db, access.site.id, user) for user in users]
    return [m for m in members if m is not None]


@router.put("/{slug}/members/{user_id}")
async def set_member(
    user_id: uuid.UUID, body: MemberUpdate, request: Request, access: Owner, db: DbSession
) -> MemberOut:
    """Grant a role by hand. Roles from IdP groups are managed in the IdP."""
    user = await db.get(AppUser, user_id)
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such active user")
    membership = await db.get(SiteMember, (access.site.id, user.id, "manual"))
    if membership is None:
        db.add(SiteMember(site_id=access.site.id, user_id=user.id, source="manual", role=body.role))
    else:
        membership.role = body.role
    audit.record(
        db,
        "site.member.set",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="user",
        target_id=user.id,
        site_id=access.site.id,
        details={"role": body.role, "user": user.display_name},
    )
    await db.commit()
    member = await _member(db, access.site.id, user)
    if member is None:  # cannot happen: the membership was just committed
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "membership not stored")
    return member


@router.delete("/{slug}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_member(user_id: uuid.UUID, request: Request, access: Owner, db: DbSession) -> Response:
    """Remove a manually granted role (an IdP-granted one stays until the IdP group changes)."""
    membership = await db.get(SiteMember, (access.site.id, user_id, "manual"))
    if membership is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no manually granted role for this user")
    await db.delete(membership)
    audit.record(
        db,
        "site.member.remove",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="user",
        target_id=user_id,
        site_id=access.site.id,
    )
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)

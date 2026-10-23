"""The current session: who is signed in, with which sites and roles."""

from __future__ import annotations

from fastapi import APIRouter
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.api.deps import AppSettings, Auth, DbSession
from bgk_vuln_radar.api.routes.teams import teams_by_site
from bgk_vuln_radar.auth.roles import load_site_roles, load_team_roles
from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import Site, UserSession
from bgk_vuln_radar.schemas.auth import SessionInfo, SiteRoleOut, UserOut

router = APIRouter(prefix="/api", tags=["session"])


async def build_session_info(db: AsyncSession, session: UserSession, settings: Settings) -> SessionInfo:
    user = session.user
    team_roles = await load_team_roles(db, user.id)
    query = select(Site).where(Site.archived.is_(False)).order_by(Site.name)
    if user.is_admin:
        # Admins see every site.
        rows = (await db.scalars(query)).all()
        site_roles = {site.id: "owner" for site in rows}
    else:
        site_roles = await load_site_roles(db, user.id)
        visible = set(site_roles) | set(team_roles)
        rows = (await db.scalars(query.where(Site.id.in_(visible)))).all() if visible else []
    teams = await teams_by_site(db, team_roles)
    sites = [
        SiteRoleOut(slug=site.slug, name=site.name, role=site_roles.get(site.id), teams=teams.get(site.id, []))
        for site in rows
    ]
    return SessionInfo(
        user=UserOut.model_validate(user),
        sites=sites,
        csrf_token=session.csrf_token,
        expires_at=session.expires_at,
        idle_timeout_seconds=settings.session_idle_minutes * 60,
    )


@router.get("/session")
async def current_session(auth: Auth, db: DbSession, settings: AppSettings) -> SessionInfo:
    """401 when not signed in; the UI then shows the login page."""
    return await build_session_info(db, auth.session, settings)

"""FastAPI dependencies: database session, authentication, CSRF and authorization.

Every route that needs a signed-in user depends on :func:`get_auth`, which also
checks the CSRF token on state-changing methods. A route cannot forget the
check: it comes with the authentication.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.auth.roles import ROLE_RANK, highest_role, load_site_roles, load_team_roles
from bgk_vuln_radar.auth.sessions import SESSION_COOKIE, session_valid
from bgk_vuln_radar.core.audit import AuditContext
from bgk_vuln_radar.core.security import hash_token, tokens_equal
from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import AppUser, Site, UserSession
from bgk_vuln_radar.models.base import utcnow

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
CSRF_HEADER = "x-csrf-token"
#: ``last_seen_at`` is written at most this often, not on every request.
TOUCH_INTERVAL_SECONDS = 60


def get_app_settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    async with request.app.state.sessionmaker() as session:
        yield session


AppSettings = Annotated[Settings, Depends(get_app_settings)]
DbSession = Annotated[AsyncSession, Depends(get_db)]


def audit_context(request: Request) -> AuditContext:
    return AuditContext(
        ip=request.client.host if request.client else None,
        request_id=getattr(request.state, "request_id", None),
    )


@dataclass(frozen=True, slots=True)
class AuthContext:
    user: AppUser
    session: UserSession
    #: Effective role per (non-archived) site the user is a member of.
    site_roles: dict[uuid.UUID, str]
    #: Effective role per team the user belongs to, grouped by the team's site.
    team_roles: dict[uuid.UUID, dict[uuid.UUID, str]]

    def role_in(self, site_id: uuid.UUID) -> str | None:
        """The user's role in the whole site; admins see every site, as owners."""
        return "owner" if self.user.is_admin else self.site_roles.get(site_id)

    def teams_in(self, site_id: uuid.UUID) -> dict[uuid.UUID, str]:
        """The user's teams in a site, with their role in each."""
        return self.team_roles.get(site_id, {})


async def get_auth(request: Request, db: DbSession, settings: AppSettings) -> AuthContext:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not signed in")
    session = await db.get(UserSession, hash_token(token))
    now = utcnow()
    if session is None or not session_valid(session, settings, now):
        if session is not None:
            await db.delete(session)
            await db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session expired")
    if request.method not in SAFE_METHODS and not tokens_equal(
        request.headers.get(CSRF_HEADER, ""), session.csrf_token
    ):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "CSRF token missing or wrong")
    if (now - session.last_seen_at).total_seconds() > TOUCH_INTERVAL_SECONDS:
        session.last_seen_at = now
        await db.commit()
    return AuthContext(
        session.user, session, await load_site_roles(db, session.user_id), await load_team_roles(db, session.user_id)
    )


Auth = Annotated[AuthContext, Depends(get_auth)]


async def require_admin(auth: Auth) -> AuthContext:
    if not auth.user.is_admin:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "admins only")
    return auth


AdminAuth = Annotated[AuthContext, Depends(require_admin)]


@dataclass(frozen=True, slots=True)
class SiteAccess:
    site: Site
    #: Role in the whole site (``owner`` for admins); ``None`` for someone who is here through teams only.
    role: str | None
    #: The caller's teams in this site, with their role in each.
    team_roles: dict[uuid.UUID, str]
    auth: AuthContext

    @property
    def whole_site(self) -> bool:
        """Whether the caller sees all of the site, or only what belongs to their teams."""
        return self.role is not None

    def role_for(self, team_ids: Iterable[uuid.UUID]) -> str | None:
        """The caller's role for something that belongs to ``team_ids`` (none: no team owns it yet).

        A role in the whole site counts everywhere, a team role only for its own
        team's things; ``None`` means the caller may not see it.
        """
        return highest_role([self.role, *(self.team_roles.get(team_id) for team_id in team_ids)])

    def analyst_teams(self) -> set[uuid.UUID]:
        return {team for team, role in self.team_roles.items() if ROLE_RANK[role] >= ROLE_RANK["analyst"]}

    def may_own(self, before: set[uuid.UUID], after: set[uuid.UUID], *, new: bool = False) -> bool:
        """Whether the caller may give software that ``before`` own (or ``new`` software) the owners ``after``
        (software added by hand, lists). The site's analysts and owners may anything; analysts of teams
        change only what one of their teams owns, add or remove only their own teams, and leave it a team."""
        if self.role is not None and ROLE_RANK[self.role] >= ROLE_RANK["analyst"]:
            return True
        mine = self.analyst_teams()
        return (new or bool(before & mine)) and bool(after) and (before ^ after) <= mine

    def may_remove(self, owners: set[uuid.UUID]) -> bool:
        """Whether the caller may remove software that ``owners`` own: only their own teams' (see ``may_own``)."""
        if self.role is not None and ROLE_RANK[self.role] >= ROLE_RANK["analyst"]:
            return True
        return bool(owners) and owners <= self.analyst_teams()


def site_access(minimum: str, *, teams: bool = False) -> Callable[..., Awaitable[SiteAccess]]:
    """Dependency for routes under ``/api/sites/{slug}`` that need at least ``minimum``.

    People with a role in the whole site get in with it, admins as owners of
    every site. With ``teams=True`` members of the site's teams get in as well,
    if one of their team roles reaches ``minimum``: such a route must limit
    what it shows and changes to ``SiteAccess.team_roles`` unless
    ``SiteAccess.whole_site``.

    A site the caller has nothing to do with answers 404, like one that does
    not exist, so site names cannot be probed.
    """
    if minimum not in ROLE_RANK:
        raise ValueError(minimum)

    async def dependency(slug: str, auth: Auth, db: DbSession) -> SiteAccess:
        site = await db.scalar(select(Site).where(Site.slug == slug))
        if site is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such site")
        role, team_roles = auth.role_in(site.id), auth.teams_in(site.id)
        if role is None and not team_roles:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such site")
        best = highest_role([role, *team_roles.values()]) if teams else role
        if best is None or ROLE_RANK[best] < ROLE_RANK[minimum]:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"needs the {minimum} role in this site")
        return SiteAccess(site, role, team_roles, auth)

    return dependency

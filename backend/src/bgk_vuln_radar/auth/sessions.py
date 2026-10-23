"""Browser sessions: creation, cookie handling and cleanup."""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import delete, or_
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.responses import Response

from bgk_vuln_radar.core.security import hash_token, new_token
from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import AppUser, OidcLoginState, UserSession
from bgk_vuln_radar.models.base import utcnow

#: ``__Host-``: the browser only accepts it over HTTPS, for this exact host and
#: path "/", so no other host or subdomain can set or overwrite it.
SESSION_COOKIE = "__Host-radar_session"
OIDC_STATE_COOKIE = "__Host-radar_oidc"


def create_session(
    db: AsyncSession, user: AppUser, settings: Settings, *, ip: str | None, user_agent: str | None
) -> tuple[str, UserSession]:
    """Start a session for ``user``.

    Returns:
        The cookie value (shown to the browser once, stored only as a hash) and
        the session row, already added to ``db``.
    """
    token = new_token()
    now = utcnow()
    session = UserSession(
        id=hash_token(token),
        user_id=user.id,
        csrf_token=new_token(),
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(hours=settings.session_absolute_hours),
        ip=ip,
        user_agent=(user_agent or "")[:256] or None,
    )
    db.add(session)
    return token, session


def session_valid(session: UserSession, settings: Settings, now: datetime) -> bool:
    """Not past the absolute lifetime, not idle for too long, account still active."""
    idle_limit = session.last_seen_at + timedelta(minutes=settings.session_idle_minutes)
    return session.expires_at > now and idle_limit > now and session.user.is_active


def set_session_cookie(response: Response, token: str) -> None:
    # No Max-Age: the cookie ends with the browser session; the server enforces
    # idle and absolute timeouts itself. SameSite=Strict: never sent on requests
    # started by another site, which already stops most CSRF.
    response.set_cookie(SESSION_COOKIE, token, httponly=True, secure=True, samesite="strict", path="/")


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE, httponly=True, secure=True, samesite="strict", path="/")


async def delete_expired(db: AsyncSession, settings: Settings) -> None:
    """Remove sessions past their lifetime or idle limit, and stale OIDC logins."""
    now = utcnow()
    await db.execute(
        delete(UserSession).where(
            or_(
                UserSession.expires_at <= now,
                UserSession.last_seen_at <= now - timedelta(minutes=settings.session_idle_minutes),
            )
        )
    )
    await db.execute(delete(OidcLoginState).where(OidcLoginState.expires_at <= now))

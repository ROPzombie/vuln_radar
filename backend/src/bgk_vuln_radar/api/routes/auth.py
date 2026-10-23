"""Sign-in and sign-out: local accounts (password + TOTP) and, if configured, OIDC."""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated

import structlog
from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy import delete, select

from bgk_vuln_radar.api.deps import AppSettings, Auth, DbSession, audit_context
from bgk_vuln_radar.api.routes.session import build_session_info
from bgk_vuln_radar.auth.accounts import totp_box, upsert_oidc_user
from bgk_vuln_radar.auth.oidc import OidcClient, OidcError
from bgk_vuln_radar.auth.sessions import (
    OIDC_STATE_COOKIE,
    SESSION_COOKIE,
    clear_session_cookie,
    create_session,
    set_session_cookie,
)
from bgk_vuln_radar.core import audit
from bgk_vuln_radar.core.crypto import InvalidToken
from bgk_vuln_radar.core.security import (
    hash_password,
    hash_token,
    new_token,
    password_needs_rehash,
    safe_next_path,
    tokens_equal,
    verify_password,
    verify_totp,
)
from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import AppUser, OidcLoginState, UserSession
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.schemas.auth import AuthConfig, LocalLoginRequest, SessionInfo

router = APIRouter(prefix="/api/auth", tags=["auth"])
log = structlog.get_logger(__name__)

#: Failed local logins in a row before the account is locked for LOCKOUT_FOR.
LOCKOUT_AFTER = 5
LOCKOUT_FOR = timedelta(minutes=15)
OIDC_LOGIN_TTL = timedelta(minutes=10)
#: Same answer for every failure, so it does not tell which part was wrong.
LOGIN_FAILED = "Sign-in failed: wrong username, password or code, or the account is locked."


@router.get("/config")
async def auth_config(settings: AppSettings) -> AuthConfig:
    return AuthConfig(local=settings.local_login_enabled, oidc=settings.oidc_enabled)


async def _start_session(
    request: Request, response: Response, db: DbSession, settings: Settings, user: AppUser, method: str
) -> UserSession:
    # A session this browser had before is dropped: a new login never reuses
    # a session ID somebody else might know (session fixation).
    previous = request.cookies.get(SESSION_COOKIE)
    if previous:
        await db.execute(delete(UserSession).where(UserSession.id == hash_token(previous)))
    token, session = create_session(
        db, user, settings, ip=audit_context(request).ip, user_agent=request.headers.get("user-agent")
    )
    user.last_login_at = utcnow()
    audit.record(
        db,
        "auth.login",
        actor=user,
        context=audit_context(request),
        target_type="user",
        target_id=user.id,
        details={"method": method},
    )
    await db.commit()
    set_session_cookie(response, token)
    return session


@router.post("/local/login")
async def local_login(
    body: LocalLoginRequest, request: Request, response: Response, db: DbSession, settings: AppSettings
) -> SessionInfo:
    """Sign-in with a local account: username, password and a TOTP code."""
    if not settings.local_login_enabled:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    now = utcnow()
    user = await db.scalar(
        select(AppUser)
        .where(AppUser.username == body.username.lower(), AppUser.auth_source == "local")
        .with_for_update()
    )
    # Runs even without an account, so timing does not reveal account names.
    password_ok = verify_password(user.password_hash if user else None, body.password.get_secret_value())
    locked = user is not None and user.locked_until is not None and user.locked_until > now
    step: int | None = None
    if user is not None and password_ok and not locked and user.is_active and user.totp_secret_enc:
        try:
            secret = totp_box(settings).decrypt(user.totp_secret_enc)
        except InvalidToken:
            log.error("auth.totp_undecryptable", user=user.username, hint="was RADAR_APP_SECRET_KEY changed?")
        else:
            step = verify_totp(secret, body.totp, last_step=user.totp_last_step)

    if user is None or step is None:
        if user is None:
            reason = "unknown_user"
        elif locked:
            reason = "locked"
        elif not user.is_active:
            reason = "inactive"
        elif user.password_hash is None:
            reason = "setup_pending"
        elif not password_ok:
            reason = "bad_password"
        else:
            reason = "bad_totp"
        details: dict[str, object] = {"method": "local", "username": body.username[:64], "reason": reason}
        if user is not None and not locked:
            user.failed_logins += 1
            if user.failed_logins >= LOCKOUT_AFTER:
                user.locked_until = now + LOCKOUT_FOR
                user.failed_logins = 0
                details["locked_until"] = user.locked_until.isoformat()
        audit.record(db, "auth.login_failed", actor=user, context=audit_context(request), details=details)
        await db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, LOGIN_FAILED)

    user.failed_logins = 0
    user.locked_until = None
    user.totp_last_step = step
    if user.password_hash and password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password.get_secret_value())
    session = await _start_session(request, response, db, settings, user, "local")
    return await build_session_info(db, session, settings)


def _oidc(request: Request) -> OidcClient:
    oidc: OidcClient | None = request.app.state.oidc
    if oidc is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "single sign-on is not configured")
    return oidc


def _drop_state_cookie(response: Response) -> None:
    response.delete_cookie(OIDC_STATE_COOKIE, httponly=True, secure=True, samesite="lax", path="/")


@router.get("/oidc/login", response_class=RedirectResponse, status_code=status.HTTP_303_SEE_OTHER)
async def oidc_login(
    request: Request, db: DbSession, next_path: Annotated[str | None, Query(alias="next", max_length=512)] = None
) -> RedirectResponse:
    """Send the browser to the identity provider."""
    oidc = _oidc(request)
    state, nonce, verifier = new_token(), new_token(), new_token(48)
    try:
        url = await oidc.authorization_url(state=state, nonce=nonce, code_verifier=verifier)
    except OidcError as exc:
        log.error("oidc.unavailable", error=str(exc))
        return RedirectResponse("/login?error=sso_unavailable", status_code=status.HTTP_303_SEE_OTHER)
    db.add(
        OidcLoginState(
            id=hash_token(state),
            nonce=nonce,
            code_verifier=verifier,
            next_path=safe_next_path(next_path),
            expires_at=utcnow() + OIDC_LOGIN_TTL,
        )
    )
    await db.commit()
    response = RedirectResponse(url, status_code=status.HTTP_303_SEE_OTHER)
    # SameSite=Lax, unlike the session cookie: the IdP sends the browser back
    # with a top-level GET from its own site, and the cookie must come along.
    response.set_cookie(
        OIDC_STATE_COOKIE,
        state,
        max_age=int(OIDC_LOGIN_TTL.total_seconds()),
        httponly=True,
        secure=True,
        samesite="lax",
        path="/",
    )
    return response


@router.get("/oidc/callback", response_class=RedirectResponse, status_code=status.HTTP_303_SEE_OTHER)
async def oidc_callback(
    request: Request,
    db: DbSession,
    settings: AppSettings,
    code: Annotated[str | None, Query(max_length=4096)] = None,
    state: Annotated[str | None, Query(max_length=512)] = None,
    error: Annotated[str | None, Query(max_length=256)] = None,
) -> RedirectResponse:
    """The identity provider sends the browser back here."""
    oidc = _oidc(request)

    async def fail(reason: str, user: AppUser | None = None) -> RedirectResponse:
        log.warning("oidc.login_failed", reason=reason)
        audit.record(
            db,
            "auth.login_failed",
            actor=user,
            context=audit_context(request),
            details={"method": "oidc", "reason": reason[:500]},
        )
        await db.commit()
        response = RedirectResponse("/login?error=sso", status_code=status.HTTP_303_SEE_OTHER)
        _drop_state_cookie(response)
        return response

    if error:
        return await fail(f"identity provider returned error {error!r}")
    cookie_state = request.cookies.get(OIDC_STATE_COOKIE)
    if not (code and state and cookie_state) or not tokens_equal(state, cookie_state):
        return await fail("state missing or not issued to this browser")
    pending = await db.get(OidcLoginState, hash_token(state))
    if pending is not None:
        await db.delete(pending)  # one use only
    if pending is None or pending.expires_at <= utcnow():
        return await fail("login request unknown or expired")
    try:
        tokens = await oidc.exchange_code(code, pending.code_verifier)
        claims = await oidc.validate_id_token(tokens["id_token"], nonce=pending.nonce)
    except OidcError as exc:
        return await fail(str(exc))

    user = await upsert_oidc_user(db, settings, claims)
    if not user.is_active:
        return await fail("account is deactivated", user)
    response = RedirectResponse(pending.next_path, status_code=status.HTTP_303_SEE_OTHER)
    _drop_state_cookie(response)
    await _start_session(request, response, db, settings, user, "oidc")
    return response


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(request: Request, auth: Auth, db: DbSession) -> Response:
    await db.delete(auth.session)
    audit.record(db, "auth.logout", actor=auth.user, context=audit_context(request))
    await db.commit()
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    clear_session_cookie(response)
    return response

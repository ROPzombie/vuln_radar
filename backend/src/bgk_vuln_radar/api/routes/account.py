"""Setting up a local account from its setup link, and changing one's own password.

Under /api/auth/ like the other sign-in endpoints, so the proxy's rate limit
covers them too.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, Response, status
from sqlalchemy import delete

from bgk_vuln_radar.api.deps import AppSettings, Auth, DbSession, audit_context
from bgk_vuln_radar.auth.accounts import (
    MIN_PASSWORD_LENGTH,
    AccountError,
    check_new_password,
    open_setup_token,
    set_local_credentials,
    totp_box,
)
from bgk_vuln_radar.core import audit
from bgk_vuln_radar.core.security import (
    hash_password,
    new_totp_secret,
    totp_provisioning_uri,
    verify_password,
    verify_totp,
)
from bgk_vuln_radar.models import UserSession
from bgk_vuln_radar.schemas.auth import PasswordChangeRequest, SetupCompleteRequest, SetupInfo, SetupStartRequest

router = APIRouter(prefix="/api/auth", tags=["account"])

INVALID_LINK = "This setup link is invalid or has expired. Ask an admin for a new one."


@router.post("/setup/start")
async def setup_start(body: SetupStartRequest, db: DbSession, settings: AppSettings) -> SetupInfo:
    """Open a setup link: the account and the TOTP seed to enrol.

    The seed is created on the first call and kept with the link, so reloading
    the page shows the same QR code.
    """
    setup = await open_setup_token(db, body.token)
    if setup is None or setup.user.username is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, INVALID_LINK)
    box = totp_box(settings)
    if setup.totp_secret_enc is None:
        secret = new_totp_secret()
        setup.totp_secret_enc = box.encrypt(secret)
    else:
        secret = box.decrypt(setup.totp_secret_enc)
    user = setup.user
    info = SetupInfo(
        username=user.username or "",
        display_name=user.display_name,
        totp_secret=secret,
        otpauth_uri=totp_provisioning_uri(secret, user.username or ""),
        expires_at=setup.expires_at,
        min_password_length=MIN_PASSWORD_LENGTH,
    )
    await db.commit()
    return info


@router.post("/setup/complete", status_code=status.HTTP_204_NO_CONTENT)
async def setup_complete(
    body: SetupCompleteRequest, request: Request, db: DbSession, settings: AppSettings
) -> Response:
    """Set password and TOTP. The link is used up; the person then signs in."""
    setup = await open_setup_token(db, body.token)
    if setup is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, INVALID_LINK)
    if setup.totp_secret_enc is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Open the setup link first.")
    user = setup.user
    password = body.password.get_secret_value()
    try:
        check_new_password(password, user)
    except AccountError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    secret = totp_box(settings).decrypt(setup.totp_secret_enc)
    step = verify_totp(secret, body.totp, last_step=None)
    if step is None:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "The code does not match. Check that the phone's clock is right and enter a fresh code.",
        )
    set_local_credentials(settings, user, password=password, totp_secret=secret, step=step)
    await db.delete(setup)
    audit.record(
        db,
        "user.setup_complete",
        actor=user,
        context=audit_context(request),
        target_type="user",
        target_id=user.id,
    )
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/password", status_code=status.HTTP_204_NO_CONTENT)
async def change_password(
    body: PasswordChangeRequest, request: Request, auth: Auth, db: DbSession, settings: AppSettings
) -> Response:
    """Change the password of the signed-in local account. Its other sessions end."""
    user = auth.user
    if user.auth_source != "local" or user.password_hash is None or user.totp_secret_enc is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "This account's password is managed by the IdP.")
    step = None
    if verify_password(user.password_hash, body.current_password.get_secret_value()):
        step = verify_totp(totp_box(settings).decrypt(user.totp_secret_enc), body.totp, last_step=user.totp_last_step)
    if step is None:
        audit.record(db, "auth.password_change_failed", actor=user, context=audit_context(request))
        await db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Current password or code wrong.")
    new_password = body.new_password.get_secret_value()
    try:
        check_new_password(new_password, user)
    except AccountError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    user.password_hash = hash_password(new_password)
    user.totp_last_step = step
    await db.execute(delete(UserSession).where(UserSession.user_id == user.id, UserSession.id != auth.session.id))
    audit.record(db, "auth.password_changed", actor=user, context=audit_context(request))
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)

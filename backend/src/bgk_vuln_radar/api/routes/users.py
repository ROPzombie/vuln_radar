"""Account administration (admins only)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import delete, select

from bgk_vuln_radar.api.deps import AdminAuth, AppSettings, DbSession, audit_context
from bgk_vuln_radar.auth.accounts import AccountError, create_local_user, issue_setup_link
from bgk_vuln_radar.core import audit
from bgk_vuln_radar.models import AppUser, UserSession
from bgk_vuln_radar.schemas.users import SetupLinkOut, UserAdminOut, UserCreate, UserCreated, UserUpdate

router = APIRouter(prefix="/api/users", tags=["users"])


@router.get("")
async def list_users(admin: AdminAuth, db: DbSession) -> list[UserAdminOut]:
    users = (await db.scalars(select(AppUser).order_by(AppUser.display_name))).all()
    return [UserAdminOut.model_validate(user) for user in users]


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_user(
    body: UserCreate, request: Request, admin: AdminAuth, db: DbSession, settings: AppSettings
) -> UserCreated:
    """Create a local account. The answer holds its setup link; it is not shown again."""
    if not settings.local_login_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "Local sign-in is switched off (RADAR_LOCAL_LOGIN_ENABLED).")
    try:
        user = await create_local_user(
            db, username=body.username, display_name=body.display_name, email=body.email, is_admin=body.is_admin
        )
    except AccountError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    setup_url, expires_at = await issue_setup_link(db, settings, user, created_by=admin.user)
    audit.record(
        db,
        "user.create",
        actor=admin.user,
        context=audit_context(request),
        target_type="user",
        target_id=user.id,
        details={"username": user.username, "is_admin": user.is_admin},
    )
    await db.commit()
    return UserCreated(user=UserAdminOut.model_validate(user), setup_url=setup_url, expires_at=expires_at)


@router.post("/{user_id}/setup-link")
async def new_setup_link(
    user_id: uuid.UUID, request: Request, admin: AdminAuth, db: DbSession, settings: AppSettings
) -> SetupLinkOut:
    """Reset the sign-in of a local account: password and TOTP are removed, its
    sessions end, and the person sets new ones through the returned link."""
    user = await db.get(AppUser, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such user")
    if user.id == admin.user.id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Change your own password under your name instead.")
    was_pending = user.pending_setup
    try:
        setup_url, expires_at = await issue_setup_link(db, settings, user, created_by=admin.user)
    except AccountError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    audit.record(
        db,
        "user.setup_link" if was_pending else "user.reset_sign_in",
        actor=admin.user,
        context=audit_context(request),
        target_type="user",
        target_id=user.id,
        details={"user": user.display_name},
    )
    await db.commit()
    return SetupLinkOut(setup_url=setup_url, expires_at=expires_at)


@router.patch("/{user_id}")
async def update_user(
    user_id: uuid.UUID, body: UserUpdate, request: Request, admin: AdminAuth, db: DbSession
) -> UserAdminOut:
    """Deactivate or reactivate an account, or grant or revoke admin rights.
    Deactivating ends the account's sessions at once."""
    user = await db.get(AppUser, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such user")
    # The caller is a working admin; as long as nobody can remove their own
    # rights, at least one admin always remains.
    losing_admin = user.is_admin and user.is_active and (body.is_active is False or body.is_admin is False)
    if user.id == admin.user.id and losing_admin:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "You cannot deactivate or demote your own account.")
    if body.is_admin is not None and body.is_admin != user.is_admin and user.auth_source != "local":
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Admin rights of IdP accounts come from IdP groups.")

    context = audit_context(request)
    if body.is_active is not None and body.is_active != user.is_active:
        user.is_active = body.is_active
        if not body.is_active:
            await db.execute(delete(UserSession).where(UserSession.user_id == user.id))
        audit.record(
            db,
            "user.activate" if body.is_active else "user.deactivate",
            actor=admin.user,
            context=context,
            target_type="user",
            target_id=user.id,
            details={"user": user.display_name},
        )
    if body.is_admin is not None and body.is_admin != user.is_admin:
        user.is_admin = body.is_admin
        audit.record(
            db,
            "user.grant_admin" if body.is_admin else "user.revoke_admin",
            actor=admin.user,
            context=context,
            target_type="user",
            target_id=user.id,
            details={"user": user.display_name},
        )
    await db.commit()
    return UserAdminOut.model_validate(user)

"""Account creation and updates for both sign-in methods.

Local accounts are the standard sign-in until an identity provider is
connected (and stay available as break-glass afterwards). An admin creates
the account; the person then opens a one-time setup link and sets their own
password and TOTP, so nobody else ever knows them.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.auth.roles import resolve_group_grants, sync_oidc_memberships
from bgk_vuln_radar.core.crypto import SecretBox
from bgk_vuln_radar.core.security import MAX_PASSWORD_LENGTH, hash_password, hash_token, new_token
from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import AccountSetupToken, AppUser, UserSession
from bgk_vuln_radar.models.base import utcnow

USERNAME_PATTERN = re.compile(r"^[a-z][a-z0-9._-]{2,63}$")
#: With TOTP as second factor, 12 characters are enough (NIST SP 800-63B asks for 8).
MIN_PASSWORD_LENGTH = 12
#: A setup link is good for this long; then the admin issues a new one.
SETUP_LINK_VALIDITY = timedelta(hours=72)


class AccountError(ValueError):
    """The request is not possible; the message is safe to show to the user."""


def totp_box(settings: Settings) -> SecretBox:
    return SecretBox(settings.app_secret_key.get_secret_value(), "totp")


def check_new_password(password: str, user: AppUser) -> None:
    """Refuse passwords that are too short, too long, or just the account's name."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise AccountError(f"The password needs at least {MIN_PASSWORD_LENGTH} characters.")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise AccountError(f"The password may have at most {MAX_PASSWORD_LENGTH} characters.")
    lowered = password.lower()
    for name in (user.username, user.display_name, user.email):
        if name and name.lower() in lowered:
            raise AccountError("The password must not contain the user name, display name or e-mail address.")


async def create_local_user(
    db: AsyncSession, *, username: str, display_name: str, email: str | None = None, is_admin: bool = False
) -> AppUser:
    """Create a local account without credentials (see :func:`issue_setup_link`)."""
    if not USERNAME_PATTERN.match(username):
        raise AccountError("User name: 3-64 characters, lower-case letters, digits, '.', '_' or '-'.")
    if await db.scalar(select(AppUser.id).where(AppUser.username == username)):
        raise AccountError(f"An account named {username!r} exists already.")
    user = AppUser(
        auth_source="local",
        username=username,
        display_name=display_name.strip() or username,
        email=email,
        is_admin=is_admin,
    )
    db.add(user)
    await db.flush()
    return user


async def issue_setup_link(
    db: AsyncSession, settings: Settings, user: AppUser, *, created_by: AppUser | None
) -> tuple[str, datetime]:
    """A new one-time setup link for a local account.

    Any earlier link stops working. If the account already had a password and
    TOTP, they are removed and its sessions end: this is how a forgotten
    password or a lost phone is handled.

    Returns:
        The link (``<public_url>/setup#<token>``) and when it expires.
    """
    if user.auth_source != "local":
        raise AccountError("Only local accounts have setup links; IdP accounts sign in through the IdP.")
    await db.execute(delete(AccountSetupToken).where(AccountSetupToken.user_id == user.id))
    if user.password_hash is not None:
        user.password_hash = None
        user.totp_secret_enc = None
        user.totp_last_step = None
        await db.execute(delete(UserSession).where(UserSession.user_id == user.id))
    user.failed_logins = 0
    user.locked_until = None
    token = new_token()
    expires_at = utcnow() + SETUP_LINK_VALIDITY
    db.add(
        AccountSetupToken(
            id=hash_token(token),
            user_id=user.id,
            created_by=created_by.id if created_by else None,
            expires_at=expires_at,
        )
    )
    # In the fragment (#), not the query: never sent to the server, so never in
    # proxy or access logs, and not in the Referer header either.
    return f"{settings.public_url}/setup#{token}", expires_at


async def open_setup_token(db: AsyncSession, token: str) -> AccountSetupToken | None:
    """The setup link behind ``token`` if it is valid: known, not expired, account active.

    The row is locked until the caller commits, so two tabs opening the same
    link at once cannot hand out two different TOTP seeds.
    """
    setup = await db.get(AccountSetupToken, hash_token(token), with_for_update=True)
    if setup is None or setup.expires_at <= utcnow() or not setup.user.is_active:
        return None
    return setup


def set_local_credentials(settings: Settings, user: AppUser, *, password: str, totp_secret: str, step: int) -> None:
    """Store a new password and TOTP seed; ``step`` is the TOTP step just used."""
    user.password_hash = hash_password(password)
    user.totp_secret_enc = totp_box(settings).encrypt(totp_secret)
    user.totp_last_step = step
    user.failed_logins = 0
    user.locked_until = None


def _claim_str(claims: Mapping[str, Any], *names: str) -> str | None:
    for name in names:
        value = claims.get(name)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


async def upsert_oidc_user(db: AsyncSession, settings: Settings, claims: Mapping[str, Any]) -> AppUser:
    """Find or create the account for validated ID token ``claims``.

    Name, e-mail, admin flag and IdP-granted site and team roles are
    refreshed from the IdP at every login: the IdP is the source of truth for
    them.
    """
    if settings.oidc_issuer is None:
        raise ValueError("OIDC is not configured")
    subject = str(claims["sub"])
    user = await db.scalar(select(AppUser).where(AppUser.issuer == settings.oidc_issuer, AppUser.subject == subject))
    groups = claims.get(settings.oidc_groups_claim)
    grants = resolve_group_grants(groups if isinstance(groups, list) else [], settings.oidc_group_map)
    display_name = _claim_str(claims, "name", "preferred_username", "email", "upn") or subject
    if user is None:
        user = AppUser(auth_source="oidc", issuer=settings.oidc_issuer, subject=subject, display_name=display_name)
        db.add(user)
        await db.flush()
    user.display_name = display_name[:200]
    user.email = (_claim_str(claims, "email", "upn") or "")[:320] or None
    user.is_admin = grants.is_admin
    await sync_oidc_memberships(db, user, grants)
    return user

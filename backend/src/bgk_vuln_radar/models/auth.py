"""Accounts, browser sessions and pending OIDC logins."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, String, Text, UniqueConstraint, false
from sqlalchemy.orm import Mapped, mapped_column, relationship

from bgk_vuln_radar.models.base import Base, new_id, utcnow


class AppUser(Base):
    """A person who can sign in, through the IdP (``oidc``) or with a local account.

    Local accounts are created by an admin and get their password and TOTP
    through a one-time setup link (:class:`AccountSetupToken`); until then they
    have neither and cannot sign in.

    Accounts are never deleted, only deactivated, so audit entries keep pointing
    at a known person.
    """

    __tablename__ = "app_user"
    __table_args__ = (
        UniqueConstraint("issuer", "subject"),
        CheckConstraint("auth_source IN ('local', 'oidc')", name="auth_source"),
        CheckConstraint(
            "(auth_source = 'local' AND username IS NOT NULL)"
            " OR (auth_source = 'oidc' AND issuer IS NOT NULL AND subject IS NOT NULL)",
            name="credentials",
        ),
        # Password and TOTP are set (and reset) together.
        CheckConstraint("(password_hash IS NULL) = (totp_secret_enc IS NULL)", name="credentials_pair"),
        CheckConstraint("mail_language IN ('en', 'de')", name="mail_language"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    auth_source: Mapped[str] = mapped_column(String(10))
    #: Login name of a local account.
    username: Mapped[str | None] = mapped_column(String(64), unique=True)
    #: IdP issuer and subject (``sub``) of an OIDC account.
    issuer: Mapped[str | None] = mapped_column(String(512))
    subject: Mapped[str | None] = mapped_column(String(255))
    display_name: Mapped[str] = mapped_column(String(200))
    email: Mapped[str | None] = mapped_column(String(320))
    #: The language of the mails the user asked for: ``en`` or ``de``.
    mail_language: Mapped[str] = mapped_column(String(2), default="en", server_default="en")
    #: The user asked for the mail about new announcements of the news board (``notify/news.py``).
    news_mail: Mapped[bool] = mapped_column(default=False, server_default=false())
    is_admin: Mapped[bool] = mapped_column(default=False)
    is_active: Mapped[bool] = mapped_column(default=True)

    password_hash: Mapped[str | None] = mapped_column(String(255))
    #: TOTP seed, encrypted with the ``totp`` key (core/crypto.py).
    totp_secret_enc: Mapped[str | None] = mapped_column(Text)
    #: Last accepted TOTP time step; older and equal steps are refused (replay).
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger)
    failed_logins: Mapped[int] = mapped_column(default=0)
    locked_until: Mapped[datetime | None]

    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_login_at: Mapped[datetime | None]

    @property
    def pending_setup(self) -> bool:
        """A local account whose owner has not set password and TOTP yet."""
        return self.auth_source == "local" and self.password_hash is None


class AccountSetupToken(Base):
    """A one-time link with which a person sets password and TOTP of a local account.

    Issued when an admin creates the account or resets its sign-in. Keyed by the
    SHA-256 of the token; the token itself only travels in the link, in the URL
    fragment, which browsers never send to servers or proxies.
    """

    __tablename__ = "account_setup_token"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    #: At most one open link per account; a new one replaces it.
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id", ondelete="CASCADE"), unique=True)
    #: TOTP seed offered during setup (encrypted), so reloading the page shows the same QR code.
    totp_secret_enc: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime]

    # Inner join: lets open_setup_token lock both rows with FOR UPDATE.
    user: Mapped[AppUser] = relationship(foreign_keys=[user_id], lazy="joined", innerjoin=True)


class UserSession(Base):
    """Server-side state behind the session cookie.

    The primary key is the SHA-256 of the cookie value: a database dump does not
    contain cookies that would let someone sign in.
    """

    __tablename__ = "user_session"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id", ondelete="CASCADE"), index=True)
    #: Sent back by the browser in the X-CSRF-Token header on state-changing requests.
    csrf_token: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(index=True)
    ip: Mapped[str | None] = mapped_column(String(45))
    user_agent: Mapped[str | None] = mapped_column(String(256))

    user: Mapped[AppUser] = relationship(lazy="joined")


class OidcLoginState(Base):
    """An authorization request sent to the IdP that has not come back yet.

    Keyed by the SHA-256 of the ``state`` parameter; the plain value also sits in
    a short-lived cookie, which ties the callback to the browser that started
    the login (no login CSRF).
    """

    __tablename__ = "oidc_login_state"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    nonce: Mapped[str] = mapped_column(String(128))
    code_verifier: Mapped[str] = mapped_column(String(128))
    next_path: Mapped[str] = mapped_column(String(512), default="/")
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(index=True)

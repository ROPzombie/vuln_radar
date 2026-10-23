"""Tokens, password hashing, TOTP and redirect checks used by authentication."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from datetime import UTC, datetime

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

#: argon2id with the RFC 9106 low-memory profile (argon2-cffi defaults).
_hasher = PasswordHasher()
#: Checked when the account does not exist, so both cases take the same time.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))

TOTP_ISSUER = "bgk-vuln-radar"
#: Longest password accepted; argon2 cost does not depend on it, but request size does.
MAX_PASSWORD_LENGTH = 1024


def new_token(nbytes: int = 32) -> str:
    """Random URL-safe token with ``nbytes`` bytes of entropy."""
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str) -> str:
    """SHA-256 of a bearer token. Stored instead of the token itself, so a
    database dump does not contain usable session cookies."""
    return hashlib.sha256(token.encode()).hexdigest()


def tokens_equal(given: str, expected: str) -> bool:
    """Constant-time comparison."""
    return hmac.compare_digest(given.encode(), expected.encode())


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    """True if ``password`` matches. ``None`` (no such account) is always False,
    after the same amount of work as a real check."""
    try:
        _hasher.verify(password_hash or _DUMMY_HASH, password)
    except VerificationError, InvalidHashError:  # VerifyMismatchError is a VerificationError
        return False
    return password_hash is not None


def password_needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


def new_totp_secret() -> str:
    return pyotp.random_base32()


def totp_provisioning_uri(secret: str, account: str) -> str:
    """``otpauth://`` URI for authenticator apps (QR code or manual entry)."""
    return pyotp.TOTP(secret).provisioning_uri(name=account, issuer_name=TOTP_ISSUER)


def verify_totp(secret: str, code: str, *, last_step: int | None, now: float | None = None) -> int | None:
    """Check a 6-digit TOTP code.

    Accepts one 30-second step of clock drift in either direction. A code is
    valid only once: steps at or before ``last_step`` are refused, so a code
    seen by someone looking over the user's shoulder cannot be replayed.

    Returns:
        The time step the code belongs to (store it as the new ``last_step``),
        or ``None`` if the code is wrong or was already used.
    """
    if len(code) != 6 or not code.isdigit():
        return None
    totp = pyotp.TOTP(secret)
    current = totp.timecode(datetime.fromtimestamp(time.time() if now is None else now, tz=UTC))
    for step in (current - 1, current, current + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(totp.generate_otp(step).encode(), code.encode()):
            return step
    return None


def safe_next_path(value: str | None) -> str:
    """Where to send the browser after login: a local absolute path, else ``/``.

    Refuses anything that a browser could resolve to another host, such as
    ``//evil.example`` or ``/\\evil.example``.
    """
    if (
        not value
        or len(value) > 512
        or not value.startswith("/")
        or value.startswith("//")
        or "\\" in value
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        return "/"
    return value

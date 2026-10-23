"""Encryption for secrets the application has to store, such as TOTP seeds.

Each purpose gets its own key, derived from ``app_secret_key`` with HKDF, so a
key used for one kind of data never decrypts another.
"""

from __future__ import annotations

import base64

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

__all__ = ["InvalidToken", "SecretBox"]


class SecretBox:
    """Authenticated encryption (Fernet: AES-128-CBC + HMAC-SHA256) for one purpose."""

    def __init__(self, app_secret_key: str, purpose: str) -> None:
        key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=f"bgk-vuln-radar:{purpose}:v1".encode(),
        ).derive(app_secret_key.encode())
        self._fernet = Fernet(base64.urlsafe_b64encode(key))

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode()).decode("ascii")

    def decrypt(self, token: str) -> str:
        """Raises :class:`InvalidToken` if the data was changed or another key was used."""
        return self._fernet.decrypt(token.encode("ascii")).decode()

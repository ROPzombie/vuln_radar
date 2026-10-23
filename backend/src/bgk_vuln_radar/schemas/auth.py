"""Sign-in and session bodies."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from pydantic import ConfigDict, Field, SecretStr, StringConstraints

from bgk_vuln_radar.core.security import MAX_PASSWORD_LENGTH
from bgk_vuln_radar.schemas.common import RequestModel, ResponseModel
from bgk_vuln_radar.schemas.teams import TeamRoleOut


class AuthConfig(ResponseModel):
    """Which sign-in methods the login page should offer."""

    local: bool
    oidc: bool


class LocalLoginRequest(RequestModel):
    # Passwords may start or end with spaces: do not strip.
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    username: Annotated[str, StringConstraints(min_length=1, max_length=64)]
    password: SecretStr = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)
    totp: Annotated[str, StringConstraints(pattern=r"^\d{6}$")]


SetupTokenValue = Annotated[str, StringConstraints(min_length=20, max_length=200, pattern=r"^[A-Za-z0-9_-]+$")]
Password = Annotated[SecretStr, Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)]
TotpCode = Annotated[str, StringConstraints(pattern=r"^\d{6}$")]


class SetupStartRequest(RequestModel):
    token: SetupTokenValue


class SetupInfo(ResponseModel):
    """What the setup page shows: the account and the TOTP seed to enrol."""

    username: str
    display_name: str
    totp_secret: str
    #: ``otpauth://`` URI for the QR code.
    otpauth_uri: str
    expires_at: datetime
    min_password_length: int


class SetupCompleteRequest(RequestModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    token: SetupTokenValue
    password: Password
    #: A current code from the authenticator app: proves the seed was enrolled.
    totp: TotpCode


class PasswordChangeRequest(RequestModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    current_password: Password
    new_password: Password
    totp: TotpCode


class UserOut(ResponseModel):
    id: uuid.UUID
    display_name: str
    username: str | None
    email: str | None
    is_admin: bool
    auth_source: str


class SiteRoleOut(ResponseModel):
    slug: str
    name: str
    #: Role in the whole site (``owner`` for admins); ``None`` for someone who is in its teams only.
    role: str | None
    teams: list[TeamRoleOut]


class SessionInfo(ResponseModel):
    user: UserOut
    sites: list[SiteRoleOut]
    #: Send back in the X-CSRF-Token header with every POST, PUT, PATCH and DELETE.
    csrf_token: str
    expires_at: datetime
    idle_timeout_seconds: int

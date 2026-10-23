"""Account administration bodies."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from pydantic import StringConstraints

from bgk_vuln_radar.schemas.common import RequestModel, ResponseModel


class UserAdminOut(ResponseModel):
    id: uuid.UUID
    display_name: str
    username: str | None
    email: str | None
    auth_source: str
    is_admin: bool
    is_active: bool
    #: A local account whose owner has not used the setup link yet.
    pending_setup: bool
    created_at: datetime
    last_login_at: datetime | None


class UserCreate(RequestModel):
    """A new local account. Its owner sets password and TOTP through the setup link."""

    username: Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9._-]{2,63}$")]
    display_name: Annotated[str, StringConstraints(min_length=1, max_length=200)]
    email: Annotated[str, StringConstraints(max_length=320, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")] | None = None
    is_admin: bool = False


class UserUpdate(RequestModel):
    is_active: bool | None = None
    #: Local accounts only; IdP accounts get the admin flag from their groups.
    is_admin: bool | None = None


class SetupLinkOut(ResponseModel):
    """Shown to the admin once; hand it to the person over a trusted channel."""

    setup_url: str
    expires_at: datetime


class UserCreated(ResponseModel):
    user: UserAdminOut
    setup_url: str
    expires_at: datetime

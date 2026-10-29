"""Site and membership bodies."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from bgk_vuln_radar.schemas.common import (
    Description,
    Mailboxes,
    MailLanguage,
    Name,
    RequestModel,
    ResponseModel,
    Slug,
)
from bgk_vuln_radar.schemas.teams import TeamRoleOut

Role = Literal["viewer", "analyst", "owner"]


class SiteCreate(RequestModel):
    slug: Slug
    name: Name
    description: Description = ""


class SiteUpdate(RequestModel):
    name: Name | None = None
    description: Description | None = None
    archived: bool | None = None
    mailboxes: Mailboxes | None = None
    mail_language: MailLanguage | None = None


class SiteOut(ResponseModel):
    id: uuid.UUID
    slug: str
    name: str
    description: str
    archived: bool
    created_at: datetime
    #: Shared mailboxes for the digest and the P1 mails of the whole site.
    mailboxes: list[str]
    #: The language of the mails to the shared mailboxes.
    mail_language: MailLanguage
    #: The caller's role in the whole site (``owner`` for admins); ``None`` if they are here through
    #: teams only.
    role: Role | None
    #: The caller's teams in this site.
    teams: list[TeamRoleOut]


class MemberOut(ResponseModel):
    user_id: uuid.UUID
    display_name: str
    email: str | None
    #: Highest of the roles below.
    role: Role
    manual_role: Role | None
    oidc_role: Role | None


class MemberUpdate(RequestModel):
    role: Role


class PersonOut(ResponseModel):
    """Someone with a role in the site or in one of its teams."""

    user_id: uuid.UUID
    display_name: str
    email: str | None
    #: Role in the whole site, if any.
    role: Role | None
    teams: list[TeamRoleOut]

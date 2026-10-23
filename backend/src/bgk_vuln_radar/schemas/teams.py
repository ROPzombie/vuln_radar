"""Team and team membership bodies."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from bgk_vuln_radar.schemas.common import Description, Name, RequestModel, ResponseModel, Slug

TeamRole = Literal["viewer", "analyst"]


class TeamRoleOut(ResponseModel):
    """One of the caller's teams, with their role in it."""

    slug: str
    name: str
    role: TeamRole


class TeamCreate(RequestModel):
    slug: Slug
    name: Name
    description: Description = ""


class TeamUpdate(RequestModel):
    name: Name | None = None
    description: Description | None = None


class TeamOut(ResponseModel):
    id: uuid.UUID
    slug: str
    name: str
    description: str
    created_at: datetime
    #: People with a role in the team.
    member_count: int
    #: The caller's role in this team, if they belong to it.
    role: TeamRole | None
    #: Rapid7 asset groups: the team owns the software of the site's machines in them.
    rapid7_groups: list[str]


class TeamMemberOut(ResponseModel):
    user_id: uuid.UUID
    display_name: str
    email: str | None
    #: Highest of the roles below.
    role: TeamRole
    manual_role: TeamRole | None
    oidc_role: TeamRole | None


class TeamMemberUpdate(RequestModel):
    role: TeamRole

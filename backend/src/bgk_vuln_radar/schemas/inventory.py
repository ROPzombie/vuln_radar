"""Rapid7 import and software inventory bodies."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import Field, StringConstraints

from bgk_vuln_radar.schemas.common import RequestModel, ResponseModel, Slug

Exposure = Literal["internet-facing", "dmz", "internal"]
SoftwareExposure = Literal["internet-facing", "dmz", "internal", "unknown"]
GroupName = Annotated[str, StringConstraints(min_length=1, max_length=200)]


class Rapid7RunOut(ResponseModel):
    id: int
    started_at: datetime
    finished_at: datetime | None
    status: Literal["running", "done", "failed"]
    #: "schedule", or the admin who asked for it.
    trigger: str
    machines: int | None
    installations: int | None
    message: str | None


class Rapid7StatusOut(ResponseModel):
    runs: list[Rapid7RunOut]
    #: From the last successful export.
    groups: int
    machines: int
    machines_with_software: int


class Rapid7GroupOut(ResponseModel):
    name: str
    machines: int
    machines_with_software: int
    exposure: Exposure | None
    #: Sites that select this group.
    sites: list[str]


class ExposureUpdate(RequestModel):
    group: GroupName
    #: None: the group stands for no exposure.
    exposure: Exposure | None


class GroupSelection(RequestModel):
    groups: list[GroupName] = Field(max_length=200)


class PreviewRequest(RequestModel):
    groups: list[GroupName] = Field(max_length=200)
    #: The site being edited, left out of the overlaps.
    site: Slug | None = None


class OverlapOut(ResponseModel):
    slug: str
    name: str
    #: Machines that also belong to this site.
    machines: int


class PreviewOut(ResponseModel):
    machines: int
    #: The rest have only an OS fingerprint (no agent, no credentialed scan).
    machines_with_software: int
    overlaps: list[OverlapOut]


class GroupCountOut(ResponseModel):
    name: str
    machines: int


class ImportOut(ResponseModel):
    id: int
    started_at: datetime
    status: Literal["done", "held", "failed"]
    is_baseline: bool
    machines: int
    machines_with_software: int
    entries: int
    added: int
    removed: int
    missing: int
    message: str | None


class SiteRapid7Out(ResponseModel):
    #: The asset groups that make up the site (chosen by admins).
    groups: list[str]
    #: Asset groups found on the site's machines, with machine counts: the choice for team groups.
    site_groups: list[GroupCountOut]
    last_import: ImportOut | None


class SoftwareTeamOut(ResponseModel):
    slug: str
    name: str
    installations: int


class SoftwareOut(ResponseModel):
    id: uuid.UUID
    vendor: str
    product: str
    version: str
    family: str
    type: str
    platform: str
    os_family: str
    os_type: str
    exposure: SoftwareExposure
    is_os: bool
    installations: int
    certainty: float
    first_seen: datetime
    last_seen: datetime
    #: Imports in a row that did not see it (it goes at three).
    missing_runs: int
    #: Teams that own it (for team members: their own teams only).
    teams: list[SoftwareTeamOut]


class SoftwarePage(ResponseModel):
    total: int
    items: list[SoftwareOut]


class CountOut(ResponseModel):
    name: str
    entries: int


class SoftwareSummaryOut(ResponseModel):
    entries: int
    installations: int
    platforms: list[CountOut]
    exposures: list[CountOut]
    #: Entries no team owns (people with a role in the whole site only).
    unassigned: int | None
    last_import: ImportOut | None

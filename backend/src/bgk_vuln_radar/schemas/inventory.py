"""Rapid7 import and software inventory bodies."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Annotated, Literal

from pydantic import Field, StringConstraints, model_validator

from bgk_vuln_radar.schemas.common import RequestModel, ResponseModel, Slug

Exposure = Literal["internet-facing", "dmz", "internal"]
SoftwareExposure = Literal["internet-facing", "dmz", "internal", "unknown"]
GroupName = Annotated[str, StringConstraints(min_length=1, max_length=200)]
SoftwareName = Annotated[str, StringConstraints(min_length=1, max_length=300)]
Version = Annotated[str, StringConstraints(max_length=200)]
Platform = Annotated[str, StringConstraints(max_length=200)]
Installations = Annotated[int, Field(ge=1, le=1_000_000)]
ListName = Annotated[str, StringConstraints(min_length=1, max_length=100)]
#: Where an entry comes from: the Rapid7 import, a list from a file, or added by hand.
Origin = Literal["rapid7", "file", "manual"]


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
    #: Entries seen with another version of the same product: kept, with their findings.
    replaced: int = 0
    missing: int
    message: str | None
    #: Who imported a list (none for Rapid7's imports).
    imported_by: str | None = None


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
    origin: Origin
    #: The name of its source: "Rapid7", the list's, or "Added by hand".
    source: str
    #: Of software added by hand: a note and the day to confirm it is still in use.
    notes: str | None
    review_by: date | None
    #: Who added or last changed it by hand or with a list, and when.
    changed_by: str | None
    changed_at: datetime | None
    #: Added by hand, and the caller may change or remove it.
    may_change: bool
    #: Of a kind the site's noise filter leaves out: not matched.
    filtered: bool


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


class AddedSoftwareIn(RequestModel):
    """Software Rapid7 does not see, added by hand: an appliance, a service."""

    vendor: SoftwareName
    product: SoftwareName
    #: Empty: any version. Every CVE of the product is then a probable finding.
    version: Version = ""
    #: The system it runs on, e.g. "Ubuntu Linux 24.04"; empty for an appliance's own firmware.
    platform: Platform = ""
    exposure: SoftwareExposure = "unknown"
    installations: Installations = 1
    notes: Annotated[str, StringConstraints(max_length=2000)] = ""
    #: The day to confirm it is still in use.
    review_by: date | None = None


class SoftwareAddIn(RequestModel):
    entries: list[AddedSoftwareIn] = Field(min_length=1, max_length=500)
    #: The teams that own them; analysts of teams only name theirs, at least one.
    teams: list[Slug] = Field(default_factory=list, max_length=20)


class SoftwareAddOut(ResponseModel):
    added: int
    #: Listed already (the same software, version, platform and exposure): the teams own them too now.
    existing: int


class SoftwareChangeIn(AddedSoftwareIn):
    teams: list[Slug] = Field(default_factory=list, max_length=20)


class ListRowIn(RequestModel):
    vendor: SoftwareName
    product: SoftwareName
    version: Version = ""
    platform: Platform = ""
    exposure: SoftwareExposure = "unknown"
    installations: Installations = 1


class SoftwareListIn(RequestModel):
    """A list of software from a file (the browser reads it); it replaces the list of that name."""

    name: ListName
    #: The team that owns its software; analysts of teams only name one of theirs.
    team: Slug | None = None
    rows: list[ListRowIn] = Field(min_length=1, max_length=5000)


class ListTeamOut(ResponseModel):
    slug: str
    name: str


class SoftwareListOut(ResponseModel):
    id: uuid.UUID
    name: str
    team: ListTeamOut | None
    entries: int
    last_import: ImportOut | None
    #: The caller may import it again or remove it.
    may_change: bool


class NoiseKind(RequestModel):
    """A kind of software by Rapid7's type, and family where that narrows the type (empty: any); software
    Rapid7 gives no type by its family alone."""

    type: Annotated[str, StringConstraints(max_length=100)] = ""
    family: Annotated[str, StringConstraints(max_length=200)] = ""

    @model_validator(mode="after")
    def _named(self) -> NoiseKind:
        if not self.type and not self.family:
            raise ValueError("a kind names a type or a family")
        return self


class NoiseFilterIn(RequestModel):
    #: The kinds the site leaves out.
    kinds: list[NoiseKind] = Field(max_length=50)


class NoiseKindOut(ResponseModel):
    type: str
    family: str
    #: The site's entries of this kind, those with open findings, and their open findings.
    entries: int
    with_findings: int
    findings: int
    #: Named by the filter itself, and left out by it (by this kind or by its type).
    in_filter: bool
    filtered: bool


class NoiseFilterOut(ResponseModel):
    #: The kinds of the site's software, those of the filter first, then the largest.
    kinds: list[NoiseKindOut]

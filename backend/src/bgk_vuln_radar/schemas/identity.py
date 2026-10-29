"""Identity resolution bodies: a site's review queue, its mapping rules, and the product search."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import Field, StringConstraints, model_validator

from bgk_vuln_radar.schemas.common import RequestModel, ResponseModel

#: A lookup key as rules store it: ``vp:google:chrome``, ``cpe:microsoft:365_apps``; or a product name
#: to watch for, which the CVE records may not name yet: ``name:Citrix:Workspace Environment Management``.
ProductKey = Annotated[str, StringConstraints(pattern=r"^(vp|cpe|purl|name):.{1,400}$", max_length=420)]
NamePart = Annotated[str, StringConstraints(max_length=300)]


class UnmappedOut(ResponseModel):
    """A software name of the site that names no known product."""

    #: Its canonical name, which a rule is made for.
    vendor: str
    product: str
    #: As the inventory shows it (one of its entries).
    shown_vendor: str
    shown_product: str
    entries: int
    installations: int
    #: The caller may decide about it (analyst of the site, or of a team owning it).
    can_decide: bool


class UnmappedPage(ResponseModel):
    items: list[UnmappedOut]
    total: int


class GapOut(ResponseModel):
    """A product whose CVEs InsightVM finds on the site's machines, with no software of the site mapped to it."""

    vendor: str
    product: str
    shown_vendor: str
    shown_product: str
    keys: list[str]
    #: CVEs of it that InsightVM finds and the radar has no finding for.
    cves: int
    #: The most machines one of them is found on.
    machines: int
    examples: list[str]


class RuleOut(ResponseModel):
    id: uuid.UUID
    vendor: str
    product: str
    any_version: bool
    action: Literal["map", "ignore"]
    keys: list[str]
    shown_vendor: str
    shown_product: str
    created_by: str | None
    created_at: datetime


class RuleCreate(RequestModel):
    """A decision about a software name: it is these products, or it is to be ignored.

    A rule for a name the site already has a rule for replaces it.
    """

    vendor: NamePart
    product: Annotated[str, StringConstraints(min_length=1, max_length=300)]
    #: For every version in the name ("Java 8 Update 401", "... 411"), not just this one.
    any_version: bool = False
    action: Literal["map", "ignore"]
    keys: list[ProductKey] = Field(default_factory=list, max_length=20)
    shown_vendor: Annotated[str, StringConstraints(max_length=300)] = ""
    shown_product: Annotated[str, StringConstraints(max_length=300)] = ""

    @model_validator(mode="after")
    def _keys_for_map_only(self) -> RuleCreate:
        if self.action == "map" and not self.keys:
            raise ValueError("a mapping needs at least one product")
        if self.action == "ignore" and self.keys:
            raise ValueError("an ignore rule names no product")
        return self


class ProductOut(ResponseModel):
    """A product the vulnerability data names, for the product picker."""

    vendor: str
    product: str
    shown_vendor: str
    shown_product: str
    keys: list[str]
    cves: int

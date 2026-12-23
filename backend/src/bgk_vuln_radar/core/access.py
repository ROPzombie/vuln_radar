"""What somebody may see across sites: whole sites they have a role in, their teams' software elsewhere.

One rule for every answer to "does it affect us?" (the lookup of a CVE, an advisory, the news board and
its mail), whoever asks: a signed-in user (``api.deps.AuthContext``), or the news mail for a subscriber.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from typing import Protocol

from sqlalchemy import ColumnElement, and_, false, or_, select

from bgk_vuln_radar.models import Finding, Software, SoftwareTeam


class Viewer(Protocol):
    """Somebody with roles in sites and teams."""

    def role_in(self, site_id: uuid.UUID) -> str | None:
        """The role in the whole site, if any."""

    def teams_in(self, site_id: uuid.UUID) -> Mapping[uuid.UUID, str]:
        """The teams of the site they belong to, with their role in each."""


def visible_findings(viewer: Viewer, sites: list[uuid.UUID]) -> ColumnElement[bool]:
    """The findings ``viewer`` may see in ``sites``: whole sites they have a role in, their teams' software
    elsewhere (as the lookup of a CVE answers "does it affect us?")."""
    visible: list[ColumnElement[bool]] = []
    for site_id in sites:
        if viewer.role_in(site_id) is not None:
            visible.append(Finding.site_id == site_id)
        elif teams := viewer.teams_in(site_id):
            owned = select(SoftwareTeam.software_id).where(SoftwareTeam.team_id.in_(list(teams)))
            visible.append(and_(Finding.site_id == site_id, Finding.software_id.in_(owned)))
    return or_(*visible) if visible else false()


def visible_software(viewer: Viewer, sites: list[uuid.UUID]) -> ColumnElement[bool]:
    """The software entries ``viewer`` may see in ``sites``, by the same rule."""
    visible: list[ColumnElement[bool]] = []
    for site_id in sites:
        if viewer.role_in(site_id) is not None:
            visible.append(Software.site_id == site_id)
        elif teams := viewer.teams_in(site_id):
            owned = select(SoftwareTeam.software_id).where(SoftwareTeam.team_id.in_(list(teams)))
            visible.append(and_(Software.site_id == site_id, Software.id.in_(owned)))
    return or_(*visible) if visible else false()

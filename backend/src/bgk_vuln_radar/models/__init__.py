"""ORM models. Importing this package registers every table on ``Base.metadata``."""

from bgk_vuln_radar.models.audit import AuditLog
from bgk_vuln_radar.models.auth import AccountSetupToken, AppUser, OidcLoginState, UserSession
from bgk_vuln_radar.models.base import Base
from bgk_vuln_radar.models.ingest import IngestError, IngestRun, RawRecord, SourceState
from bgk_vuln_radar.models.inventory import (
    EXPOSURES,
    ExposureGroup,
    InventoryImport,
    InventorySource,
    Rapid7GroupSet,
    Rapid7Run,
    SiteRapid7Group,
    Software,
    SoftwareTeam,
    TeamRapid7Group,
)
from bgk_vuln_radar.models.site import SITE_ROLES, Site, SiteMember
from bgk_vuln_radar.models.team import TEAM_ROLES, Team, TeamMember

__all__ = [
    "EXPOSURES",
    "SITE_ROLES",
    "TEAM_ROLES",
    "AccountSetupToken",
    "AppUser",
    "AuditLog",
    "Base",
    "ExposureGroup",
    "IngestError",
    "IngestRun",
    "InventoryImport",
    "InventorySource",
    "OidcLoginState",
    "Rapid7GroupSet",
    "Rapid7Run",
    "RawRecord",
    "Site",
    "SiteMember",
    "SiteRapid7Group",
    "Software",
    "SoftwareTeam",
    "SourceState",
    "Team",
    "TeamMember",
    "TeamRapid7Group",
    "UserSession",
]

"""How site and team roles combine for something that belongs to teams."""

from __future__ import annotations

import uuid

from bgk_vuln_radar.api.deps import AuthContext, SiteAccess
from bgk_vuln_radar.models import AppUser, Site, UserSession

LINUX, WINDOWS = uuid.uuid4(), uuid.uuid4()
AUTH = AuthContext(AppUser(), UserSession(), {}, {})


def test_a_team_role_counts_for_its_own_team_only() -> None:
    access = SiteAccess(Site(), None, {LINUX: "analyst"}, AUTH)
    assert not access.whole_site
    assert access.role_for([LINUX]) == "analyst"
    assert access.role_for([WINDOWS]) is None
    assert access.role_for([WINDOWS, LINUX]) == "analyst", "software owned by two teams"
    assert access.role_for([]) is None, "software no team owns yet is for site roles"


def test_a_site_role_counts_everywhere_and_a_team_role_can_raise_it() -> None:
    access = SiteAccess(Site(), "viewer", {LINUX: "analyst"}, AUTH)
    assert access.whole_site
    assert access.role_for([]) == "viewer"
    assert access.role_for([WINDOWS]) == "viewer"
    assert access.role_for([LINUX]) == "analyst"

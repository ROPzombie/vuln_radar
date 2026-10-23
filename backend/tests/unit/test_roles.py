from __future__ import annotations

import uuid

from bgk_vuln_radar.auth.roles import GroupGrants, effective_roles, higher_role, highest_role, resolve_group_grants

GROUP_MAP = {
    "GG-Radar-Admins": "admin",
    "GG-Radar-BGA-Read": "site:bga:viewer",
    "GG-Radar-BGA-Analysts": "site:bga:analyst",
    "GG-Radar-UBS-Owners": "site:ubs:owner",
    "GG-Radar-BGK-Linux": "team:bgk:linux:analyst",
    "GG-Radar-BGK-Linux-Read": "team:bgk:linux:viewer",
    "GG-Radar-BGA-Linux": "team:bga:linux:viewer",
}


def test_groups_map_to_admin_and_highest_site_role() -> None:
    grants = resolve_group_grants(
        ["GG-Radar-BGA-Read", "GG-Radar-BGA-Analysts", "GG-Radar-UBS-Owners", "Domain Users"], GROUP_MAP
    )
    assert grants == GroupGrants(is_admin=False, sites={"bga": "analyst", "ubs": "owner"})
    assert resolve_group_grants(["GG-Radar-Admins"], GROUP_MAP) == GroupGrants(is_admin=True)


def test_team_groups_map_to_the_highest_role_per_team() -> None:
    grants = resolve_group_grants(["GG-Radar-BGK-Linux-Read", "GG-Radar-BGK-Linux", "GG-Radar-BGA-Linux"], GROUP_MAP)
    # Teams of the same name in two sites are different teams.
    assert grants.teams == {("bgk", "linux"): "analyst", ("bga", "linux"): "viewer"}
    assert grants.sites == {} and not grants.is_admin


def test_unknown_and_non_string_groups_are_ignored() -> None:
    assert resolve_group_grants(["nope", 42, None, {"x": 1}], GROUP_MAP) == GroupGrants()


def test_effective_role_is_the_highest_of_all_sources() -> None:
    site = uuid.uuid4()
    other = uuid.uuid4()
    assert effective_roles([(site, "viewer"), (site, "owner"), (other, "analyst")]) == {
        site: "owner",
        other: "analyst",
    }
    assert higher_role(None, "viewer") == "viewer"
    assert higher_role("analyst", None) == "analyst"
    assert highest_role([None, "viewer", "owner", "analyst"]) == "owner"
    assert highest_role([None, None]) is None

"""From Rapid7 machines to software entries: platforms, exposures, aggregation, the schedule."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest

from bgk_vuln_radar.inventory.platforms import exposure_of, platform_name
from bgk_vuln_radar.inventory.rapid7 import (
    ASSET_PREFIX,
    SOFTWARE_PREFIX,
    Selection,
    aggregate,
    group_sets,
    read_installations,
    read_machines,
    table_files,
)
from bgk_vuln_radar.inventory.runs import is_import_hour
from rapid7_export import scenario_machines, write_export


@pytest.mark.parametrize(
    ("os", "platform"),
    [
        (("Windows", "Microsoft", "Windows Server 2022", "10.0.20348"), "Microsoft Windows Server 2022"),
        (("Linux", "Ubuntu", "Linux", "24.04.3"), "Ubuntu Linux 24.04"),
        (("Linux", "Oracle", "Linux", "9.6"), "Oracle Linux 9.6"),
        (("Linux", "AlmaLinux", "Linux", "9.7"), "AlmaLinux 9.7"),
        (("Linux", "Ubuntu", "Ubuntu Linux", "22.04"), "Ubuntu Linux 22.04"),
        (("Linux", "SUSE", "Linux Enterprise Server", "15.2"), "SUSE Linux Enterprise Server 15.2"),
        (("", "", "", ""), ""),
    ],
)
def test_platform_names(os: tuple[str, str, str, str], platform: str) -> None:
    assert platform_name(*os) == platform


def test_the_most_exposed_group_wins() -> None:
    groups = {"DMZ": "dmz", "Internet": "internet-facing", "Office": "internal"}
    assert exposure_of(["Office", "DMZ"], groups) == "dmz"
    assert exposure_of(["DMZ", "Internet", "Office"], groups) == "internet-facing"
    assert exposure_of(["Elsewhere"], groups) == "unknown"


@pytest.mark.parametrize(
    ("utc", "runs"),
    [
        (datetime(2026, 7, 1, 3, 0, tzinfo=UTC), True),  # summer time: 05:00 in Berlin
        (datetime(2026, 7, 1, 4, 0, tzinfo=UTC), False),
        (datetime(2026, 1, 15, 4, 0, tzinfo=UTC), True),  # winter time
        (datetime(2026, 1, 15, 3, 0, tzinfo=UTC), False),
    ],
)
def test_the_daily_run_is_at_five_in_berlin(utc: datetime, runs: bool) -> None:
    assert is_import_hour(int(utc.timestamp())) is runs


def test_machines_become_software_entries(tmp_path: Path) -> None:
    write_export(tmp_path, scenario_machines())
    machines = read_machines(table_files(tmp_path, ASSET_PREFIX))
    bgk, linux, windows = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    selection = Selection(
        bgk, frozenset({"BGK all"}), {linux: frozenset({"BGK Linux"}), windows: frozenset({"BGK Windows"})}
    )
    result = aggregate(
        machines, read_installations(table_files(tmp_path, SOFTWARE_PREFIX), machines), [selection], {"DMZ": "dmz"}
    )
    assert result.rows == 10, "every row counts, also the two that cannot be used"
    (stack,) = result.stacks
    assert len(stack.machines) == 3 and len(stack.machines_with_software) == 3
    entries = {(e.product, e.platform, e.exposure): e for e in stack.entries.values()}
    # The same package on a DMZ machine and on an unclassified one: two entries.
    assert len(entries["openssl", "Ubuntu Linux 24.04", "dmz"].machines) == 1
    assert len(entries["openssl", "Ubuntu Linux 24.04", "unknown"].machines) == 1
    chrome = entries["Google Chrome", "Microsoft Windows Server 2022", "unknown"]
    assert stack.team_installations(chrome) == {windows: 1}
    # The OS is an entry of its own, with its full version.
    windows_os = entries["Windows Server 2022", "Microsoft Windows Server 2022", "unknown"]
    assert windows_os.is_os and windows_os.version == "10.0.20348" and windows_os.os_type == "Server"
    assert entries["7-Zip", "Microsoft Windows Server 2022", "unknown"].certainty == 0.6
    assert len(stack.entries) == 9
    assert stack.group_machines == {"BGK all": 3, "BGK Linux": 2, "BGK Windows": 1, "DMZ": 1}


def test_the_catalog_counts_group_combinations(tmp_path: Path) -> None:
    write_export(tmp_path, scenario_machines())
    machines = read_machines(table_files(tmp_path, ASSET_PREFIX))
    result = aggregate(machines, read_installations(table_files(tmp_path, SOFTWARE_PREFIX), machines), [], {})
    sets = {
        tuple(groups): (count, with_software)
        for groups, count, with_software in group_sets(machines, result.machines_with_software)
    }
    assert sets[("BGA all",)] == (2, 1), "one of the two BGA machines has no software list"
    assert sets[("BGK Linux", "BGK all", "DMZ")] == (1, 1)
    assert sum(count for count, _ in sets.values()) == 5

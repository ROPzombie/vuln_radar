"""Windows itself: Rapid7's products and feature updates as Microsoft's products and builds."""

from __future__ import annotations

import json

import pytest

from bgk_vuln_radar.matching.verdicts import Statement, evaluate
from bgk_vuln_radar.matching.windows import is_windows, windows_release
from bgk_vuln_radar.normalize.cve5 import parse_cve5

from conftest import FIXTURES


@pytest.mark.parametrize(
    ("product", "version", "expected"),
    [
        # As Rapid7 reports BGK's machines (2026-10-25).
        ("Windows Server 2025", "24H2", ("Windows Server 2025", "10.0.26100")),
        ("Windows 11", "25H2", ("Windows 11 Version 25H2", "10.0.26200")),
        ("Windows 11", "24H2", ("Windows 11 Version 24H2", "10.0.26100")),
        ("Windows Server 2022", "21H2", ("Windows Server 2022", "10.0.20348")),
        ("Windows Server 2019 Standard Edition", "1809", ("Windows Server 2019", "10.0.17763")),
        ("Windows Server 2012 R2 Datacenter Edition", "6.3", ("Windows Server 2012 R2", "6.3.9600")),
        ("Windows 10", "22h2", ("Windows 10 Version 22H2", "10.0.19045")),
        # A build instead of a feature update (software added by hand, other imports).
        ("Windows 11", "10.0.26100", ("Windows 11 Version 24H2", "10.0.26100")),
        ("Windows Server 2025", "10.0.26100.6899", ("Windows Server 2025", "10.0.26100.6899")),
    ],
)
def test_releases(product: str, version: str, expected: tuple[str, str]) -> None:
    release = windows_release("Microsoft", product, version)
    assert release is not None and (release.product, release.build) == expected


@pytest.mark.parametrize(
    ("product", "version"),
    [
        ("Windows", ""),
        ("Windows", "2022"),
        ("Windows 11", "26H1"),
        ("Windows Server 2008 R2 Standard Edition", "SP1"),
        ("Windows Server 2025", "10.0.20348"),  # another release's build
    ],
)
def test_unknown_releases_are_not_guessed(product: str, version: str) -> None:
    assert windows_release("Microsoft", product, version) is None
    assert is_windows("Microsoft", product)


def test_other_systems_are_not_windows() -> None:
    assert windows_release("Cisco", "NX-OS", "10.3(5)") is None
    assert not is_windows("Cisco", "NX-OS")


def test_a_build_line_cannot_tell_the_monthly_update() -> None:
    record = json.loads((FIXTURES / "cve5" / "CVE-2024-49138.json").read_text())
    line = windows_release("Microsoft", "Windows Server 2025", "24H2")
    assert line is not None and not line.exact
    (row,) = [row for row in parse_cve5(record).affected if row["key"] == line.key]
    statement = Statement(feed="cvelist", key=row["key"], ranges=row["ranges"], quality=row["quality"])
    assert evaluate(line.build, statement).verdict == "unknown"
    assert line.note == "24H2 is build 10.0.26100; the inventory does not show the installed monthly update"
    # With the whole build, December 2024's update (10.0.26100.2605) decides.
    for build, verdict in [("10.0.26100.2454", "affected"), ("10.0.26100.2605", "not_affected")]:
        exact = windows_release("Microsoft", "Windows Server 2025", build)
        assert exact is not None and exact.exact
        assert evaluate(exact.build, statement).verdict == verdict
    # Another release's ranges do not apply to the line.
    (server_2022,) = [row for row in parse_cve5(record).affected if row["key"] == "microsoft:windows server 2022"]
    other = Statement(feed="cvelist", key=server_2022["key"], ranges=server_2022["ranges"])
    assert evaluate(line.build, other).verdict == "not_affected"

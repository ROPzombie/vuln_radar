"""Version order: dpkg's and rpm's rules, and the natural order for CNA ranges."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from bgk_vuln_radar.matching.versions import compare, compare_deb, compare_generic, compare_rpm


@pytest.mark.parametrize(
    ("lower", "higher"),
    [
        ("1.0~rc1", "1.0"),
        ("1.0", "1.0+b1"),
        ("1.0", "1.0a"),
        ("2.0", "1:0.1"),
        ("1.0-1", "1.0-1ubuntu1"),
        ("3.0.2-0ubuntu1.8", "3.0.2-0ubuntu1.18"),
        ("1:8.9p1-3ubuntu0.9", "1:8.9p1-3ubuntu0.10"),
        ("2.46-3", "2.46-3ubuntu0.1"),
        ("1.2.3~22.04.1", "1.2.3"),
        ("0:5.15.0-53", "0:5.15.0-161"),
        ("2:21.1.4-2ubuntu1.7~22.04.15", "2:21.1.4-2ubuntu1.7~22.04.16"),
        ("1.21.5-1ubuntu22.04.1", "1:1.21.5-1ubuntu22.04.1"),
        ("7.81.0-1ubuntu1.20+esm1", "7.81.0-1ubuntu1.21"),
    ],
)
def test_dpkg_order(lower: str, higher: str) -> None:
    assert compare_deb(lower, higher) == -1
    assert compare_deb(higher, lower) == 1
    assert compare_deb(lower, lower) == 0


def test_dpkg_equal_spellings() -> None:
    assert compare_deb("0:1.0", "1.0") == 0
    assert compare_deb("1.0-0", "1.0") == 0
    assert compare_deb("1.010", "1.10") == 0


@pytest.mark.parametrize("bad", ["", "a:1.0", "1.0 beta", "1:"])
def test_dpkg_refuses_what_is_no_version(bad: str) -> None:
    with pytest.raises(ValueError, match=r"version|epoch"):
        compare_deb(bad, "1.0")


@pytest.mark.parametrize(
    ("lower", "higher"),
    [
        ("1.0", "1.0.1"),
        ("1.0", "1.0.0"),
        ("1.0~rc1", "1.0"),
        ("1.0", "1.0^git1"),
        ("1.0^git1", "1.0.1"),
        ("1.0", "1.0a"),
        ("1.0a", "1.0.1"),
        ("8.7p1-38.0.2.el9", "8.7p1-45.0.2.el9"),
        ("2.48.1-1.el9_5", "2.48.1-1.el9_6"),
        ("5.15.0-309.180.4.2.el9uek", "5.15.0-325.221.6.4.el9uek"),
        ("0:6.12.0-207.111.5.4.el9uek", "0:6.12.0-207.111.5.4.el10uek"),
        ("0:3.0-1.el9", "1:2.52-4.el9"),
        ("8.7p1-38.0.2.el9", "0:8.7p1-38.0.2.el9_4.1"),
        ("999:39.31.5.1-999.40.el9", "1000:1-1.el9"),
    ],
)
def test_rpm_order(lower: str, higher: str) -> None:
    assert compare_rpm(lower, higher) == -1
    assert compare_rpm(higher, lower) == 1
    assert compare_rpm(higher, higher) == 0


def test_rpm_equal_spellings() -> None:
    assert compare_rpm("0:8.7p1-38.el9", "8.7p1-38.el9") == 0
    assert compare_rpm("1.001", "1.1") == 0
    assert compare_rpm("1.0", "1.0-5.el9") == 0  # no release on one side: any release matches


@pytest.mark.parametrize(
    ("lower", "higher"),
    [
        ("1.2.3", "1.2.10"),
        ("2.4.0-rc1", "2.4.0"),
        ("2.4.0-beta", "2.4.0-rc1"),
        ("1.0a1", "1.0"),
        ("1.1.1", "1.1.1w"),
        ("1.1.1w", "1.1.2"),
        ("8.9", "8.9p1"),
        ("22.2R3", "22.2R3-S2"),
        ("8u391", "8u401"),
        ("10.3(4a)", "10.3(5)"),
        ("141.0.7390.65", "141.0.7390.122"),
        ("2.4", "2.4.1"),
        ("1.0-rc1", "1.0.1"),
        ("13.1-64.28", "14.1-73.41"),
        # A year in front against two digits: Adobe Reader's versions then and now.
        ("2017.009.20058", "26.001.21563"),
        ("17.009.20044", "2017.009.20058"),
        ("8.1", "2015.006.30523"),
        ("231.8109.175", "2023.1.1"),  # a build number (JetBrains' 2023.1) is no year
    ],
)
def test_natural_order(lower: str, higher: str) -> None:
    assert compare_generic(lower, higher) == -1
    assert compare_generic(higher, lower) == 1


def test_natural_order_equal_spellings() -> None:
    assert compare_generic("V3.1.0", "3.1.0") == 0
    assert compare_generic("1.0.0", "1.0") == 0
    assert compare_generic("2.4.58", "2.4.58") == 0


def test_versions_that_cannot_be_ordered() -> None:
    # Rapid7 may report a Windows build without its last part.
    assert compare_generic("10.0.26100", "10.0.26100.4349") is None
    assert compare_generic("10.0.26100.4349", "10.0.26100") == 1  # more precise than the bound: fine
    assert compare_generic("latest", "1.0") is None
    assert compare("a1b2c3d4e5f6", "0123456789ab", "git") is None
    assert compare("not a version", "1.0", "deb") is None


def test_the_scheme_picks_the_rules() -> None:
    assert compare("1.0~rc1", "1.0", "deb") == -1
    assert compare("1.0~rc1", "1.0", "rpm") == -1
    assert compare("1.0^git1", "1.0", "rpm") == 1
    assert compare("2.4.0-rc1", "2.4.0", "semver") == -1


_VERSION = st.from_regex(r"\A(?:[0-9]:)?[0-9][0-9a-z.+~]{0,8}(?:-[0-9a-z.+~]{1,6})?\Z")


@given(_VERSION, _VERSION, _VERSION)
def test_dpkg_order_is_consistent(a: str, b: str, c: str) -> None:
    assert compare_deb(a, b) == -compare_deb(b, a)
    if compare_deb(a, b) <= 0 and compare_deb(b, c) <= 0:
        assert compare_deb(a, c) <= 0


@given(_VERSION, _VERSION)
def test_rpm_order_is_antisymmetric(a: str, b: str) -> None:
    assert compare_rpm(a, b) == -compare_rpm(b, a)

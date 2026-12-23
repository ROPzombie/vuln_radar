"""The matcher's pieces: distributions and their packages, verdicts, priorities."""

from __future__ import annotations

import pytest

from bgk_vuln_radar.matching.distros import (
    ALMALINUX,
    ORACLE,
    UBUNTU,
    dist_tag,
    distro_of,
    for_release,
    is_distro_package,
    kernel_release,
    split_kernel_release,
)
from bgk_vuln_radar.matching.priority import Facts, priority
from bgk_vuln_radar.matching.verdicts import (
    AFFECTED,
    NOT_AFFECTED,
    UNKNOWN,
    Outcome,
    Statement,
    combine,
    evaluate,
)

A, U = "affected", "unaffected"


@pytest.mark.parametrize(
    ("platform", "expected"),
    [
        # The platforms of BGK's machines on 2026-10-25.
        ("Ubuntu Linux 22.04", (UBUNTU, "22.04")),
        ("Ubuntu Linux 24.04", (UBUNTU, "24.04")),
        ("Ubuntu Linux", (UBUNTU, None)),
        ("Oracle Linux 9.6", (ORACLE, "9")),
        ("Oracle Linux 9.8", (ORACLE, "9")),
        ("AlmaLinux 9.7", (ALMALINUX, "9")),
        ("LINUX 5.4", None),
        ("Cisco NX-OS 10.3", None),
        ("Microsoft Windows Server 2025", None),
        ("Debian Linux 13", None),
    ],
)
def test_platforms_name_distribution_and_release(platform: str, expected: object) -> None:
    assert distro_of(platform) == expected


def test_distro_packages() -> None:
    assert is_distro_package("Ubuntu", is_os=False)
    assert is_distro_package("Linux", is_os=False)  # Rapid7's vendor of RPMs
    assert is_distro_package("Debian", is_os=False)
    assert not is_distro_package("Google", is_os=False)
    assert not is_distro_package("Oracle", is_os=False)  # Oracle Java, Oracle Database
    assert not is_distro_package("Ubuntu", is_os=True)


def test_kernel_images() -> None:
    assert kernel_release("linux-image-5.15.0-161-generic") == "5.15.0-161-generic"
    assert kernel_release("linux-image-unsigned-6.8.0-59-generic") == "6.8.0-59-generic"
    assert kernel_release("linux-modules-5.15.0-161-generic") is None  # one kernel, one set of findings
    assert kernel_release("linux-image-generic") is None  # the metapackage
    assert split_kernel_release("5.15.0-1069-aws-64k") == ("5.15.0", "1069", "aws-64k")


def test_rpm_dist_tags() -> None:
    assert dist_tag("0:2.48.1-1.el9_5") == "el9_5"
    assert dist_tag("5.15.0-309.180.4.2.el9uek") == "el9uek"
    assert dist_tag("8.7p1-47.el9_7.alma.1") == "el9_7"
    assert dist_tag("1.0-1") is None
    assert for_release("0:6.12.0-207.111.5.4.el9uek", "9")
    assert not for_release("0:6.12.0-207.111.5.4.el10uek", "9")
    assert not for_release("0:4.4.20-5.el8", "9")
    assert for_release("1.0-1", "9")


def cve(*ranges: dict[str, str], quality: str = "range", default: str | None = None) -> Statement:
    return Statement("cvelist", "vp:x", list(ranges), quality, default)


def test_cve_ranges() -> None:
    fixed = cve({"status": A, "scheme": "semver", "introduced": "2.4.0", "fixed": "2.4.58"})
    assert evaluate("2.4.57", fixed).verdict == AFFECTED
    assert evaluate("2.4.58", fixed).verdict == NOT_AFFECTED
    assert evaluate("2.3.9", fixed).verdict == NOT_AFFECTED
    assert evaluate("2.4.1", cve({"status": A, "scheme": "generic", "exact": "2.4.1"})).verdict == AFFECTED


def test_unaffected_wins_and_default_status() -> None:
    backport = cve(
        {"status": A, "scheme": "generic", "fixed": "2.0"},
        {"status": U, "scheme": "generic", "exact": "1.9.5"},
    )
    assert evaluate("1.9.5", backport).verdict == NOT_AFFECTED
    assert evaluate("1.9.4", backport).verdict == AFFECTED
    everything = cve(quality="all", default="affected")
    assert evaluate("7.0", everything).verdict == AFFECTED
    listed = cve({"status": U, "scheme": "generic", "introduced": "3.0"}, default="affected")
    assert evaluate("2.0", listed).verdict == AFFECTED
    assert evaluate("3.1", listed).verdict == NOT_AFFECTED


def test_the_default_does_not_cover_versions_after_the_listed_ones() -> None:
    # Adobe's records (CVE-2024-49535): Reader up to these versions, default "affected".
    adobe = cve(
        {"status": A, "scheme": "generic", "last_affected": "24.005.20307"},
        {"status": A, "scheme": "generic", "last_affected": "20.005.30730"},
        default="affected",
    )
    assert evaluate("26.001.21563", adobe).verdict == NOT_AFFECTED
    assert evaluate("24.005.20307", adobe).verdict == AFFECTED
    fixed = cve({"status": A, "scheme": "generic", "introduced": "2.0", "fixed": "2.5"}, default="affected")
    assert evaluate("2.5", fixed).verdict == NOT_AFFECTED
    assert evaluate("1.0", fixed).verdict == AFFECTED  # before the listed ones: the default holds
    open_ended = cve({"status": A, "scheme": "generic", "introduced": "3.0"}, default="affected")
    assert evaluate("9.0", open_ended).verdict == AFFECTED


def test_a_version_at_or_past_the_fix_of_its_line_is_not_affected() -> None:
    # PHP's records (CVE-2024-4577): "8.1.*" below 8.1.29, "8.2.*" below 8.2.20, "8.3.*" below 8.3.8, and the
    # default "affected" for the lines not named. Found by the spot-check of 2026-11-08: PHP 8.2.35 was a P1.
    php = cve(
        {"status": "affected", "scheme": "semver", "introduced": "8.1", "fixed": "8.1.29"},
        {"status": "affected", "scheme": "semver", "introduced": "8.2", "fixed": "8.2.20"},
        {"status": "affected", "scheme": "semver", "introduced": "8.3", "fixed": "8.3.8"},
        default="affected",
    )
    outcomes = {v: evaluate(v, php) for v in ("8.2.35", "8.2.20", "8.2.19", "8.1.28", "8.4.1", "7.4.33")}
    # Inside a listed range the fix is the interval's; past it, none is due.
    fix = {v: o.detail.get("fixed") or o.detail.get("interval", {}).get("fixed") for v, o in outcomes.items()}
    assert {v: (o.verdict, fix[v]) for v, o in outcomes.items()} == {
        "8.2.35": (NOT_AFFECTED, None),  # past the fix of its line
        "8.2.20": (NOT_AFFECTED, None),  # the fix itself
        "8.2.19": (AFFECTED, "8.2.20"),
        "8.1.28": (AFFECTED, "8.1.29"),
        "8.4.1": (NOT_AFFECTED, None),  # newer than every version the record lists
        "7.4.33": (AFFECTED, None),  # a line the record does not name: the default holds (EOL, vulnerable)
    }
    assert outcomes["8.2.35"].detail["note"] == "at or past the fix of its version line, 8.2.20"
    # An open lower bound names no line: a version past its fix is not affected either.
    one = cve({"status": "affected", "scheme": "generic", "introduced": "0", "fixed": "1.2.3"}, default="affected")
    assert evaluate("1.5", one).verdict == NOT_AFFECTED
    assert evaluate("1.2.2", one).verdict == AFFECTED


def test_a_record_that_lists_only_the_fixes() -> None:
    # Mozilla's records (CVE-2026-92035): unaffected from Firefox 156, ESR 153.3 and ESR 140.17; nothing else.
    mozilla = cve(
        {"status": U, "scheme": "rpm", "introduced": "140.17", "fixed": "141"},
        {"status": U, "scheme": "rpm", "introduced": "153.3", "fixed": "154"},
        {"status": U, "scheme": "rpm", "introduced": "156"},
    )
    installed = ("151.0.3.567", "153.2.0", "140.16", "128.14.0", "153.3", "156.0.1")
    outcomes = {version: evaluate(version, mozilla) for version in installed}
    assert {version: (o.verdict, o.detail.get("fixed")) for version, o in outcomes.items()} == {
        "151.0.3.567": (AFFECTED, "156"),  # a release: ESR 153.3 is not its fix
        "153.2.0": (AFFECTED, "153.3"),
        "140.16": (AFFECTED, "140.17"),
        "128.14.0": (AFFECTED, "156"),  # an ESR line the record no longer lists
        "153.3": (NOT_AFFECTED, None),
        "156.0.1": (NOT_AFFECTED, None),
    }
    # Newer than every version a record lists: not affected, whatever its default says.
    fixed_once = cve({"status": U, "scheme": "generic", "exact": "2.0.5"}, default="affected")
    assert evaluate("2.1", fixed_once).verdict == NOT_AFFECTED
    before = evaluate("2.0.4", fixed_once)
    assert (before.verdict, before.detail["fixed"]) == (AFFECTED, "2.0.5")
    # Unaffected before it came in ("< 5.10") names no version above: the default holds.
    introduced = cve({"status": U, "scheme": "generic", "fixed": "5.10"}, default="affected")
    assert evaluate("6.0", introduced).verdict == AFFECTED


def test_branches_netscaler() -> None:
    netscaler = cve(
        {"status": A, "scheme": "generic", "fixed": "14.1-73.41"},
        {"status": A, "scheme": "generic", "fixed": "13.1-64.28"},
    )
    assert evaluate("13.1-70.1", netscaler).verdict == NOT_AFFECTED  # not "below 14.1-73.41"
    assert evaluate("13.1-60.2", netscaler).verdict == AFFECTED
    assert evaluate("14.1-12.3", netscaler).verdict == AFFECTED
    assert evaluate("12.1-55.1", netscaler).verdict == AFFECTED  # an older line: every bound applies


def test_what_cannot_be_told() -> None:
    assert evaluate("1.0", cve(quality="missing")).verdict == UNKNOWN
    unparseable = cve({"status": A, "scheme": "generic", "fixed": "2.0"}, quality="unparseable")
    assert evaluate("1.0", unparseable).verdict == AFFECTED  # an understood part says so
    assert evaluate("3.0", unparseable).verdict == UNKNOWN  # a part not understood might cover it
    windows = cve({"status": A, "scheme": "generic", "introduced": "10.0.26100.0", "fixed": "10.0.26100.4349"})
    assert evaluate("10.0.26100", windows).verdict == UNKNOWN  # no revision: cannot be told


def test_all_statements_count_together() -> None:
    def outcome(verdict: str, clean: bool = True) -> Outcome:
        return Outcome(verdict, clean)

    assert combine([outcome(NOT_AFFECTED), outcome(AFFECTED, clean=False)]) == AFFECTED
    assert combine([outcome(NOT_AFFECTED), outcome(UNKNOWN, clean=False)]) == NOT_AFFECTED
    assert combine([outcome(NOT_AFFECTED, clean=False), outcome(UNKNOWN, clean=False)]) == UNKNOWN
    assert combine([]) == NOT_AFFECTED


def distro(*ranges: dict[str, str], note: str | None = None) -> Statement:
    return Statement("ubuntu_oval", "ubuntu:22.04/src:openssh", list(ranges), distro=True, note=note)


def test_ubuntu_advisories() -> None:
    openssh = distro({"status": A, "scheme": "deb", "fixed": "1:8.9p1-3ubuntu0.10"})
    assert evaluate("1:8.9p1-3ubuntu0.6", openssh).verdict == AFFECTED
    assert evaluate("1:8.9p1-3ubuntu0.10", openssh).verdict == NOT_AFFECTED
    assert evaluate("1:8.9p1-3ubuntu0.13", openssh).detail == {"fixed": "1:8.9p1-3ubuntu0.10"}
    unfixed = distro({"status": "unknown", "scheme": "deb"}, note="might be affected; no fix yet")
    assert evaluate("1.0-1", unfixed).verdict == UNKNOWN
    # The archive's fix and Ubuntu Pro's: either one fixes it.
    both = distro(
        {"status": A, "scheme": "deb", "fixed": "7.81.0-1ubuntu1.21"},
        {"status": A, "scheme": "deb", "fixed": "7.81.0-1ubuntu1.21+esm1"},
    )
    assert evaluate("7.81.0-1ubuntu1.21", both).verdict == NOT_AFFECTED
    assert evaluate("7.81.0-1ubuntu1.20", both).verdict == AFFECTED


def test_rpm_builds_and_streams() -> None:
    webkit = distro(
        {"status": A, "scheme": "rpm", "fixed": "0:2.48.1-1.el9_5"},
        {"status": A, "scheme": "rpm", "fixed": "0:2.48.1-1.el9_6"},
    )
    assert evaluate("2.48.1-1.el9_5", webkit).verdict == NOT_AFFECTED  # its own minor release's build
    assert evaluate("2.46.5-1.el9_5", webkit).verdict == AFFECTED
    assert evaluate("2.48.0-1.el9", webkit).verdict == AFFECTED
    uek = distro(
        {"status": A, "scheme": "rpm", "fixed": "0:5.15.0-325.221.6.4.el9uek", "stream": "5.15.0"},
        {"status": A, "scheme": "rpm", "fixed": "0:6.12.0-207.111.5.4.el9uek", "stream": "6.12.0"},
    )
    assert evaluate("5.15.0-309.180.4.2.el9uek", uek).verdict == AFFECTED
    assert evaluate("5.15.0-330.1.el9uek", uek).verdict == NOT_AFFECTED  # not "below 6.12.0"
    assert evaluate("6.12.0-207.111.5.4.el9uek", uek).verdict == NOT_AFFECTED
    other = distro({"status": A, "scheme": "rpm", "fixed": "0:6.12.0-1.el9uek", "stream": "6.12.0"})
    assert evaluate("5.4.17-2136.el9uek", other).verdict == NOT_AFFECTED


def test_kernels_by_abi() -> None:
    linux = distro({"status": A, "scheme": "deb", "fixed": "0:5.15.0-163"})
    assert evaluate("0:5.15.0-161", linux).verdict == AFFECTED
    assert evaluate("0:5.15.0-163", linux).verdict == NOT_AFFECTED


@pytest.mark.parametrize(
    ("confidence", "facts", "exposure", "expected"),
    [
        ("confirmed", Facts(kev=True, cvss=5.0), "internal", ("P1", "in CISA KEV")),
        ("probable", Facts(ssvc_exploitation="active"), "unknown", ("P1", "exploited (CISA SSVC)")),
        ("probable", Facts(msrc_exploited=True, cvss=7.8), "unknown", ("P1", "exploited (Microsoft)")),
        ("confirmed", Facts(msrc_exploited=True, kev=True), "unknown", ("P1", "in CISA KEV")),  # KEV's word first
        ("confirmed", Facts(epss=0.42, cvss=5.0), "internal", ("P2", "EPSS 42%")),
        (
            "confirmed",
            Facts(ssvc_exploitation="poc", ssvc_automatable="yes"),
            "internal",
            ("P2", "public proof of concept, automatable (CISA SSVC)"),
        ),
        ("confirmed", Facts(cvss=9.8), "internal", ("P2", "CVSS 9.8")),
        ("confirmed", Facts(cvss=7.5), "internal", ("P3", "CVSS 7.5")),
        ("confirmed", Facts(cvss=5.3), "internal", ("P4", "CVSS 5.3")),
        ("confirmed", Facts(), "internal", ("P4", "no CVSS score yet")),
        (
            "confirmed",
            Facts(cvss=7.5, attack_vector="NETWORK"),
            "internet-facing",
            ("P2", "CVSS 7.5; internet-facing, attackable over the network"),
        ),
        ("confirmed", Facts(cvss=7.5, attack_vector="LOCAL"), "internet-facing", ("P3", "CVSS 7.5")),
        ("possible", Facts(cvss=9.8), "internal", ("P3", "CVSS 9.8; only a similar name")),
        ("possible", Facts(kev=True), "internal", ("P2", "in CISA KEV")),
    ],
)
def test_priorities(confidence: str, facts: Facts, exposure: str, expected: tuple[str, str]) -> None:
    assert priority(confidence, facts, exposure) == expected

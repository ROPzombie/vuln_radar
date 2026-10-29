"""The pieces of normalisation: version ranges, CPE names, keys, CVSS, KEV and EPSS rows."""

from __future__ import annotations

from datetime import UTC, date, datetime
from typing import Any

import pytest

from bgk_vuln_radar.normalize.cpe import parse_cpe
from bgk_vuln_radar.normalize.cvss import Metric, attack_vector, display_metric, metrics_from, severity_for, ssvc_from
from bgk_vuln_radar.normalize.keys import normalize_name, purl_key, purl_type_for, vp_key
from bgk_vuln_radar.normalize.ranges import cpe_match_ranges, cve5_ranges, is_version
from bgk_vuln_radar.normalize.simple import RecordError, epss_row, kev_row

A = "affected"


@pytest.mark.parametrize(
    ("versions", "default", "intervals", "quality"),
    [
        ([{"version": "2.4.1", "status": A}], None, [{"status": A, "scheme": "generic", "exact": "2.4.1"}], "range"),
        (
            [{"version": "0", "lessThan": "1.2", "status": A, "versionType": "semver"}],
            "unaffected",
            [{"status": A, "scheme": "semver", "fixed": "1.2"}],
            "range",
        ),
        (
            [{"version": "2.0", "lessThan": "*", "status": A}],
            None,
            [{"status": A, "scheme": "generic", "introduced": "2.0"}],
            "range",
        ),
        (
            [{"version": "1.0", "lessThanOrEqual": "1.4.7", "status": A, "versionType": "python"}],
            None,
            [{"status": A, "scheme": "pypi", "introduced": "1.0", "last_affected": "1.4.7"}],
            "range",
        ),
        (
            [{"version": "5.10", "lessThan": "5.*", "status": "unaffected"}],
            A,
            [{"status": "unaffected", "scheme": "generic", "introduced": "5.10", "fixed": "6"}],
            "range",
        ),
        ([{"version": "*", "status": A}], None, [{"status": A, "scheme": "generic"}], "range"),
        (None, A, [], "all"),
        ([], "unaffected", [], "missing"),
        ([{"version": "abc123", "lessThan": "def456", "status": A, "versionType": "git"}], None, [], "unparseable"),
        # Commits without the git type are still commits.
        ([{"version": "46738b1317e1", "lessThan": "646cd236c55e", "status": A}], None, [], "unparseable"),
        ([{"version": "2.3 series", "status": A}], None, [], "unparseable"),
        ([{"version": "before 2.3", "status": A}], None, [{"status": A, "scheme": "generic", "fixed": "2.3"}], "range"),
        ([{"version": "1.0", "status": "broken"}], None, [], "unparseable"),
        ([{"version": "1.0", "lessThan": "n/a", "status": A}], None, [], "unparseable"),
        (
            [{"version": "before version 23.20.0", "status": A}],
            None,
            [{"status": A, "scheme": "generic", "fixed": "23.20.0"}],
            "range",
        ),
        # GitLab writes ranges as comparisons (Wireshark's CVEs).
        (
            [{"version": ">=4.0.0, <4.0.6", "status": A}, {"version": "=3.6.0", "status": A}],
            None,
            [
                {"status": A, "scheme": "generic", "introduced": "4.0.0", "fixed": "4.0.6"},
                {"status": A, "scheme": "generic", "exact": "3.6.0"},
            ],
            "range",
        ),
        ([{"version": ">=2.0, >=3.0", "status": A}], None, [], "unparseable"),
        ([{"version": ">=4.0, <3.0", "status": A}], None, [], "unparseable"),
        # Adobe (CVE-2020-24441): an entry "unspecified" up to "None" next to the real one.
        (
            [
                {"version": "unspecified", "lessThanOrEqual": "20.6.2", "status": A, "versionType": "custom"},
                {"version": "unspecified", "lessThanOrEqual": "None", "status": A, "versionType": "custom"},
            ],
            None,
            [{"status": A, "scheme": "generic", "last_affected": "20.6.2"}],
            "range",
        ),
        # Placeholders say nothing about versions: no problem, just no information.
        ([{"version": "n/a", "status": A}], None, [], "missing"),
        ([{"version": "unspecified", "status": A}], A, [], "all"),
        (
            [{"version": "n/a", "lessThan": "2.0", "status": A}],
            None,
            [{"status": A, "scheme": "generic", "fixed": "2.0"}],
            "range",
        ),
        ([{"version": "V3.1.0", "status": A}], None, [{"status": A, "scheme": "generic", "exact": "V3.1.0"}], "range"),
        # Prose ranges, only when the whole statement is one.
        (
            [{"version": "42.00 and prior", "status": A}],
            None,
            [{"status": A, "scheme": "generic", "last_affected": "42.00"}],
            "range",
        ),
        (
            [{"version": "All versions < V4.1.4", "status": A}],
            None,
            [{"status": A, "scheme": "generic", "fixed": "V4.1.4"}],
            "range",
        ),
        (
            [{"version": "< 6.24.0", "status": A}],
            None,
            [{"status": A, "scheme": "generic", "fixed": "6.24.0"}],
            "range",
        ),
        (
            [{"version": "prior to 3.4", "status": A}],
            None,
            [{"status": A, "scheme": "generic", "fixed": "3.4"}],
            "range",
        ),
        (
            [{"version": "2.1 and later", "status": A}],
            None,
            [{"status": A, "scheme": "generic", "introduced": "2.1"}],
            "range",
        ),
        ([{"version": "ECOS 9.2.1.0 and below", "status": A}], None, [], "unparseable"),
        ([{"version": "until 2.0", "status": A}], None, [], "unparseable"),
        # Both ends in prose: Apache's older records (CVE-2019-0232), and the like.
        (
            [{"version": "9.0.0.M1 to 9.0.17", "status": A}, {"version": "8.5.0 to 8.5.39", "status": A}],
            None,
            [
                {"status": A, "scheme": "generic", "introduced": "9.0.0.M1", "last_affected": "9.0.17"},
                {"status": A, "scheme": "generic", "introduced": "8.5.0", "last_affected": "8.5.39"},
            ],
            "range",
        ),
        (
            [{"version": "from 2.x through 2.4.x", "status": A}],
            None,
            [{"status": A, "scheme": "generic", "introduced": "2", "fixed": "2.5"}],
            "range",
        ),
        (
            [{"version": "between 3.0 and 3.2", "status": A}],
            None,
            [{"status": A, "scheme": "generic", "introduced": "3.0", "last_affected": "3.2"}],
            "range",
        ),
        ([{"version": "1.2 and 1.3", "status": A}], None, [], "unparseable"),  # two versions, not a range
        ([{"version": "5.0 to 4.0", "status": A}], None, [], "unparseable"),
    ],
)
def test_cve5_ranges(versions: Any, default: Any, intervals: list[dict[str, str]], quality: str) -> None:
    result = cve5_ranges(versions, default)
    assert (result.intervals, result.quality) == (intervals, quality)
    assert (result.note is not None) == (quality == "unparseable")


def test_release_and_build_only_for_netscaler() -> None:
    patch = [{"version": "14.1", "lessThan": "8.50", "status": A, "versionType": "patch"}]
    netscaler = cve5_ranges(patch, "unaffected", vendor="NetSclaer", product="NetScaler Gateway")
    assert netscaler.intervals == [{"status": A, "scheme": "generic", "introduced": "14.1", "fixed": "14.1-8.50"}]
    # Anyone else: an upper bound below the lower one is not a range.
    other = cve5_ranges(patch, "unaffected", vendor="Example", product="Gateway")
    assert (other.intervals, other.quality) == ([], "unparseable")
    assert other.note == "upper bound '8.50' is below the lower bound '14.1'"
    # Ordinary ranges of type "patch" stay ordinary, also for Citrix's other products.
    ordinary = [{"version": "2.6.0", "lessThan": "2.6.10", "status": A, "versionType": "patch"}]
    assert cve5_ranges(ordinary, None, vendor="OpenVPN", product="OpenVPN").intervals == [
        {"status": A, "scheme": "generic", "introduced": "2.6.0", "fixed": "2.6.10"}
    ]
    workspace = [{"version": "1", "lessThan": "25.5.1.15", "status": A, "versionType": "patch"}]
    assert cve5_ranges(workspace, None, vendor="Citrix", product="Citrix Workspace app").intervals[0]["fixed"] == (
        "25.5.1.15"
    )


@pytest.mark.parametrize(
    ("start", "end", "bounds"),
    [
        ("16.1.x", "16.1.2.2", {"introduced": "16.1", "fixed": "16.1.2.2"}),  # F5: the branch from its start
        ("13.x", "13.5.2", {"introduced": "13", "fixed": "13.5.2"}),
        ("V2", "2.3.9.34", {"introduced": "V2", "fixed": "2.3.9.34"}),
        ("8.3-CE", "8.3.102-CE", {"introduced": "8.3-CE", "fixed": "8.3.102-CE"}),
        ("1.0.0-rc1", "1.0.0", {"introduced": "1.0.0-rc1", "fixed": "1.0.0"}),
        ("20.4", "20.4R3-S1", {"introduced": "20.4", "fixed": "20.4R3-S1"}),  # Junos
        ("1.27.0-0", "1.27.0-rc.3", {"introduced": "1.27.0-0", "fixed": "1.27.0-rc.3"}),
    ],
)
def test_ranges_with_suffixes_and_branches(start: str, end: str, bounds: dict[str, str]) -> None:
    result = cve5_ranges([{"version": start, "lessThan": end, "status": A}], None)
    assert (result.intervals, result.quality) == ([{"status": A, "scheme": "generic", **bounds}], "range")


@pytest.mark.parametrize(
    ("start", "end"),
    [("10.0.19043.0", "10.0.19041.3570"), ("19.0.0", "16.0.10417.20207"), ("22.3", "22.2R3-S2"), ("6.8.4", "6.8.3")],
)
def test_contradicting_bounds_are_refused(start: str, end: str) -> None:
    result = cve5_ranges([{"version": start, "lessThan": end, "status": A}], None)
    assert (result.intervals, result.quality) == ([], "unparseable")
    assert result.note is not None and "below the lower bound" in result.note


def test_a_fix_named_twice_bounds_everything_before_it() -> None:
    """Google's Chrome records: "version" and "lessThan" both the fix, an empty range by the letter."""
    chrome = cve5_ranges(
        [{"version": "152.0.7977.65", "lessThan": "152.0.7977.65", "status": A, "versionType": "custom"}], None
    )
    assert (chrome.intervals, chrome.quality) == (
        [{"status": A, "scheme": "generic", "fixed": "152.0.7977.65"}],
        "range",
    )
    # Up to and including a version is just that version, not everything before it.
    only = cve5_ranges([{"version": "3.2", "lessThanOrEqual": "3.2", "status": A}], None)
    assert only.intervals == [{"status": A, "scheme": "generic", "introduced": "3.2", "last_affected": "3.2"}]


def test_wildcard_upper_bounds() -> None:
    result = cve5_ranges([{"version": "6.6.30", "lessThanOrEqual": "6.6.x", "status": "unaffected"}], A)
    assert result.intervals == [{"status": "unaffected", "scheme": "generic", "introduced": "6.6.30", "fixed": "6.7"}]


def test_changes_split_a_range_and_are_sorted_by_version() -> None:
    versions = [
        {
            "version": "1.0",
            "lessThan": "2.0",
            "status": A,
            "changes": [{"at": "1.10", "status": "unaffected"}, {"at": "1.9", "status": A}],
        }
    ]
    assert cve5_ranges(versions, None).intervals == [
        {"status": A, "scheme": "generic", "introduced": "1.0", "fixed": "1.9"},
        {"status": A, "scheme": "generic", "introduced": "1.9", "fixed": "1.10"},
        {"status": "unaffected", "scheme": "generic", "introduced": "1.10", "fixed": "2.0"},
    ]


def test_registry_decides_the_scheme_without_a_version_type() -> None:
    result = cve5_ranges([{"version": "0", "lessThan": "4.2", "status": A}], None, "maven")
    assert result.intervals[0]["scheme"] == "maven"


@pytest.mark.parametrize("value", ["1", "v2.4", "8u511-b32", "2:1.2.3-1ubuntu1", "10.0.17763.6659"])
def test_versions(value: str) -> None:
    assert is_version(value)


@pytest.mark.parametrize("value", ["", "b32", "perf", "n/a", "https://aka.ms/x", "1.0 series", "x" * 120, None])
def test_not_versions(value: object) -> None:
    assert not is_version(value)


def test_cpe_parsing() -> None:
    cpe = parse_cpe("cpe:2.3:a:jenkins:pipeline\\:_groovy:2.6\\-beta:*:*:*:*:jenkins:*:*")
    assert cpe is not None
    assert (cpe.part, cpe.key, cpe.version, cpe.update) == ("a", "jenkins:pipeline\\:_groovy", "2.6-beta", "*")
    old = parse_cpe("cpe:/a:Python:Python:3.0")
    assert old is not None and (old.key, old.version) == ("python:python", "3.0")
    for bad in ("cpe:2.3:a:vendor", "cpe:2.3:x:v:p:*:*:*:*:*:*:*:*", "cpe:2.3:a:*:p:*:*:*:*:*:*:*:*", "nope", 5):
        assert parse_cpe(bad) is None


@pytest.mark.parametrize(
    ("match", "version", "intervals", "quality"),
    [
        (
            {"versionStartIncluding": "2.0", "versionEndExcluding": "2.4.62"},
            "*",
            [{"status": A, "scheme": "generic", "introduced": "2.0", "fixed": "2.4.62"}],
            "range",
        ),
        ({}, "*", [{"status": A, "scheme": "generic"}], "all"),
        ({}, "-", [], "missing"),
        ({}, "1.8.0", [{"status": A, "scheme": "generic", "exact": "1.8.0"}], "range"),
        ({"versionEndIncluding": "b32"}, "*", [], "unparseable"),
        ({"versionStartIncluding": "3.0", "versionEndExcluding": "2.1"}, "*", [], "unparseable"),
    ],
)
def test_cpe_match_ranges(match: dict[str, str], version: str, intervals: list[dict[str, str]], quality: str) -> None:
    cpe = parse_cpe(f"cpe:2.3:a:apache:http_server:{version}:*:*:*:*:*:*:*")
    assert cpe is not None
    result = cpe_match_ranges({"vulnerable": True, **match}, cpe)
    assert (result.intervals, result.quality) == (intervals, quality)


def test_names_and_keys() -> None:
    assert normalize_name("Dell Inc.", vendor=True) == "dell"
    assert normalize_name("Foo Co., Ltd.", vendor=True) == "foo"
    assert normalize_name("Intel(R) Corporation", vendor=True) == "intel"
    assert normalize_name("Microsoft® Office™ LTSC 2021") == "microsoft office ltsc 2021"
    assert normalize_name("Java SE") == "java se"  # products keep "SE"
    assert vp_key("Oracle Corporation", "Oracle Java SE") == "oracle:oracle java se"
    assert vp_key("n/a", "WP Plugin") == ":wp plugin"
    assert vp_key("Vendor", "  ") is None


def test_package_keys() -> None:
    assert purl_key("https://pypi.org", "Django_Rest.Framework") == "pypi/django-rest-framework"
    assert purl_key("https://repo.maven.apache.org/maven2", "org.apache.logging.log4j:log4j-core") == (
        "maven/org.apache.logging.log4j/log4j-core"
    )
    assert purl_key("https://www.npmjs.com/", "Lodash") == "npm/lodash"
    assert purl_key("https://example.org/registry", "pkg") is None
    assert purl_type_for("https://repo.maven.apache.org/other") is None
    assert purl_key("https://pypi.org", "") is None


def test_severity() -> None:
    assert [severity_for(s, "3.1") for s in (0, 3.9, 4.0, 7.0, 9.0)] == ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    assert severity_for(10.0, "2.0") == "HIGH"


def test_shown_metric_order() -> None:
    def m(provider: str, version: str) -> Metric:
        return Metric(provider, version, 5.0, "MEDIUM", None)

    candidates = [m("nvd", "3.1"), m("adp:Other", "3.1"), m("adp:CISA-ADP", "3.1"), m("cna", "2.0"), m("cna", "3.0")]
    order = []
    while candidates:
        shown = display_metric(candidates)
        assert shown is not None
        order.append((shown.provider, shown.version))
        candidates.remove(shown)
    assert order == [("cna", "3.0"), ("adp:CISA-ADP", "3.1"), ("nvd", "3.1"), ("adp:Other", "3.1"), ("cna", "2.0")]
    assert display_metric([]) is None


def test_metrics_attack_vector_and_ssvc() -> None:
    entries = [
        {"cvssV2_0": {"baseScore": 6.5, "vectorString": "AV:N/AC:L/Au:S/C:P/I:P/A:P"}},
        {"cvssV3_1": {"baseScore": 7.8, "baseSeverity": "high", "vectorString": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N"}},
        {"cvssV3_1": {"baseScore": 1.0}},
    ]
    found = metrics_from(entries, "cna")
    assert [(x.version, x.score, x.severity) for x in found] == [("2.0", 6.5, "MEDIUM"), ("3.1", 7.8, "HIGH")]
    assert attack_vector(found[1].vector) == "LOCAL" and attack_vector(found[0].vector) == "NETWORK"
    assert attack_vector(None) is None
    ssvc = ssvc_from([{"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "Active"}]}}}])
    assert ssvc == {"exploitation": "active"}
    assert ssvc_from([{"other": {"type": "kev", "content": {}}}]) is None


def test_kev_and_epss_rows() -> None:
    kev = kev_row(
        "CVE-2024-3400",
        {"vendorProject": "Palo Alto Networks", "dateAdded": "2024-04-12", "knownRansomwareCampaignUse": "Known"},
    )
    assert (kev["vendor"], kev["date_added"], kev["known_ransomware"], kev["due_date"]) == (
        "Palo Alto Networks",
        date(2024, 4, 12),
        True,
        None,
    )
    scored = datetime(2026, 10, 24, 12, 3, tzinfo=UTC)
    assert epss_row("CVE-1999-0001", {"epss": 0.04753, "percentile": 0.9186}, scored) == {
        "cve_id": "CVE-1999-0001",
        "score": 0.04753,
        "percentile": 0.9186,
        "scored_on": date(2026, 10, 24),
    }
    for bad in ({"epss": 1.5, "percentile": 0.5}, {"epss": True, "percentile": 0.5}, {"epss": "0.1", "percentile": 0}):
        with pytest.raises(RecordError):
            epss_row("CVE-1999-0001", bad, scored)
    with pytest.raises(RecordError):
        kev_row("not-a-cve", {})

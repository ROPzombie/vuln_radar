"""CVE JSON 5 normalisation, on real records from CVE List V5 (tests/fixtures/cve5)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from bgk_vuln_radar.normalize.cve5 import Cve5Error, NormalizedCve, parse_cve5
from bgk_vuln_radar.normalize.cvss import display_metric

from conftest import FIXTURES


def record(cve_id: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / "cve5" / f"{cve_id}.json").read_text())
    return data


def parse(cve_id: str) -> NormalizedCve:
    return parse_cve5(record(cve_id))


def rows(cve: NormalizedCve, key: str) -> list[dict[str, Any]]:
    return [row for row in cve.affected if row["key"] == key]


def test_oracle_exact_versions_and_a_broken_cpe_range() -> None:
    cve = parse("CVE-2026-114820")
    assert cve.vuln["state"] == "published" and cve.vuln["assigner"] == "oracle"
    assert cve.vuln["cwes"] == ["CWE-327"]  # from CISA's ADP: the CNA gave prose only
    assert (cve.vuln["ssvc_exploitation"], cve.vuln["ssvc_automatable"], cve.vuln["ssvc_technical_impact"]) == (
        "none",
        "yes",
        "total",
    )
    assert [(m.provider, m.version, m.score) for m in cve.metrics] == [("cna", "3.1", 9.1)]

    (java,) = rows(cve, "oracle:oracle java se")  # "Oracle Corporation" loses its legal form
    assert java["quality"] == "range" and java["key_type"] == "vp"
    assert {"status": "affected", "scheme": "generic", "exact": "11.0.33.0.2"} in java["ranges"]
    assert len(java["ranges"]) == 7

    # cpeApplicability states "8u511 ≤ v ≤ b32": not a range, so never matched as one.
    (cpe,) = rows(cve, "oracle:java_se")
    assert cpe["origin"] == "cna:cpeApplicability" and cpe["quality"] == "unparseable"
    assert "'b32'" in cpe["note"]
    assert {"status": "affected", "scheme": "generic", "exact": "17.0.21.0.2"} in cpe["ranges"]


def test_go_package_with_semver_ranges_and_cisa_scores() -> None:
    cve = parse("CVE-2026-33818")
    (package,) = [row for row in cve.affected if row["key_type"] == "purl"]
    assert package["key"] == "golang/encoding/asn1"
    assert package["default_status"] == "unaffected"
    assert package["ranges"] == [
        {"status": "affected", "scheme": "semver", "fixed": "1.25.13"},
        {"status": "affected", "scheme": "semver", "introduced": "1.26.0-0", "fixed": "1.26.6"},
        {"status": "affected", "scheme": "semver", "introduced": "1.27.0-0", "fixed": "1.27.0-rc.3"},
    ]
    assert [(m.provider, m.score) for m in cve.metrics] == [("adp:CISA-ADP", 7.5)]
    assert cve.vuln["cwes"] == ["CWE-400"]  # once, though the CNA and CISA both name it


def test_vuldb_lists_four_cvss_versions_and_shows_4_0() -> None:
    cve = parse("CVE-2026-116044")
    assert sorted(m.version for m in cve.metrics) == ["2.0", "3.0", "3.1", "4.0"]
    shown = display_metric(cve.metrics)
    assert shown is not None and (shown.version, shown.score, shown.severity) == ("4.0", 5.3, "MEDIUM")
    assert {row["key"] for row in cve.affected} == {"prasathmani:tinyfilemanager"}
    assert {row["key_type"] for row in cve.affected} == {"vp", "cpe"}


def test_cvss_4_with_extra_keys_is_read() -> None:
    cve = parse("CVE-2026-115557")
    assert [(m.provider, m.version) for m in cve.metrics] == [("cna", "4.0")]


def test_kernel_wildcards_and_git_ranges() -> None:
    cve = parse("CVE-2026-89623")
    semver = [row for row in cve.affected if row["key"] == "linux:linux" and row["default_status"] == "affected"]
    assert {"status": "unaffected", "scheme": "semver", "introduced": "6.6.157", "fixed": "6.7"} in semver[0]["ranges"]
    git = [row for row in cve.affected if row["note"] == "git commit ranges ignored"]
    assert git and all(r["scheme"] == "semver" for row in git for r in row["ranges"])


def test_rejected_record() -> None:
    cve = parse("CVE-2026-109111")
    assert cve.vuln["state"] == "rejected"
    assert cve.vuln["description"].startswith("This CVE ID has been rejected or withdrawn")
    assert cve.affected == [] and cve.metrics == []


def test_a_change_beyond_the_range_end_is_ignored() -> None:
    (row,) = parse("CVE-2026-110892").affected
    assert row["ranges"] == [{"status": "affected", "scheme": "generic", "last_affected": "1.12.2"}]
    assert row["quality"] == "range"


def test_log4j_changes_with_a_meaningless_upper_bound() -> None:
    cve = parse("CVE-2021-44228")
    (log4j,) = rows(cve, "apache software foundation:apache log4j2")
    assert log4j["quality"] == "range"
    assert log4j["ranges"] == [
        {"status": "affected", "scheme": "generic", "introduced": "2.0-beta9", "fixed": "2.3.1"},
        {"status": "unaffected", "scheme": "generic", "introduced": "2.3.1", "fixed": "2.4"},
        {"status": "affected", "scheme": "generic", "introduced": "2.4", "fixed": "2.12.2"},
        {"status": "unaffected", "scheme": "generic", "introduced": "2.12.2", "fixed": "2.13.0"},
        {"status": "affected", "scheme": "generic", "introduced": "2.13.0", "fixed": "2.15.0"},
    ]
    shown = display_metric(cve.metrics)
    assert shown is not None and (shown.provider, shown.score) == ("adp:CISA-ADP", 10.0)


def test_windows_build_ranges() -> None:
    (row,) = rows(parse("CVE-2024-49138"), "microsoft:windows 10 version 1809")
    assert row["ranges"] == [
        {"status": "affected", "scheme": "generic", "introduced": "10.0.17763.0", "fixed": "10.0.17763.6659"}
    ]


def test_office_links_instead_of_versions_are_unparseable() -> None:
    cve = parse("CVE-2024-21413")
    (apps,) = rows(cve, "microsoft:microsoft 365 apps for enterprise")
    assert apps["quality"] == "unparseable" and "aka.ms" in apps["note"] and apps["ranges"] == []
    (office_2016,) = rows(cve, "microsoft:microsoft office 2016")
    assert office_2016["quality"] == "range"


def test_placeholder_vendor() -> None:
    (row,) = parse("CVE-2025-15705").affected
    assert row["key"] == ":contact form by supsystic" and row["vendor"] == "Unknown"


def test_references_are_http_only_and_deduplicated() -> None:
    data = record("CVE-2026-33818")
    data["containers"]["cna"]["references"] += [
        {"url": "javascript:alert(1)"},
        {"url": "ftp://example.org/x"},
        {"url": data["containers"]["cna"]["references"][0]["url"], "tags": ["patch"]},
    ]
    refs = parse_cve5(data).vuln["references"]
    assert all(r["url"].startswith(("https://", "http://")) for r in refs)
    assert len({r["url"] for r in refs}) == len(refs)
    assert "patch" in refs[0]["tags"]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.pop("cveMetadata"),
        lambda d: d["cveMetadata"].update(cveId="CVE-26-1"),
        lambda d: d["cveMetadata"].update(state="RESERVED"),
    ],
)
def test_unusable_records_are_refused(mutate: Any) -> None:
    data = record("CVE-2026-33818")
    mutate(data)
    with pytest.raises(Cve5Error):
        parse_cve5(data)


def test_hostile_record_shapes_do_not_crash() -> None:
    data = record("CVE-2026-33818")
    cna = data["containers"]["cna"]
    cna["affected"] = [None, "x", {"vendor": 5, "product": ["a"], "versions": "1.0"}, {"product": "p", "versions": [7]}]
    cna["metrics"] = [{"cvssV3_1": {"baseScore": "9.8"}}, {"cvssV3_1": {"baseScore": 99}}, None]
    cna["problemTypes"] = [None, {"descriptions": "CWE-79"}]
    cve = parse_cve5(data)
    assert [row["key"] for row in cve.affected if row["origin"] == "cna"] == [":p"]
    assert all(m.provider != "cna" for m in cve.metrics)


def test_netscaler_release_and_build() -> None:
    """Citrix Bleed: NetScaler writes "release 14.1, builds below 8.50" as 14.1 < 8.50."""
    cve = parse("CVE-2023-4966")
    (adc,) = rows(cve, "citrix:netscaler adc")
    assert adc["ranges"] == [
        {"status": "affected", "scheme": "generic", "introduced": "14.1", "fixed": "14.1-8.50"},
        {"status": "affected", "scheme": "generic", "introduced": "13.1", "fixed": "13.1-49.15"},
        {"status": "affected", "scheme": "generic", "introduced": "13.0", "fixed": "13.0-92.19"},
    ]
    # The FIPS and NDcPP editions are lines of their own and stay not understood.
    assert adc["quality"] == "unparseable" and "NetScaler edition '13.1-FIPS'" in adc["note"]


def test_a_product_and_a_system_beside_it_limit_the_product_to_that_system() -> None:
    """cpeApplicability like NVD's configurations: an app (vulnerable) AND an OS (not) is the app on that OS."""
    data = record("CVE-2026-114820")
    data["containers"]["cna"]["cpeApplicability"] = [
        {
            "operator": "AND",
            "nodes": [
                {
                    "operator": "OR",
                    "negate": False,
                    "cpeMatch": [
                        {
                            "vulnerable": True,
                            "criteria": "cpe:2.3:a:example:agent:*:*:*:*:*:*:*:*",
                            "versionEndExcluding": "5.2",
                        }
                    ],
                },
                {
                    "operator": "OR",
                    "negate": False,
                    "cpeMatch": [
                        {"vulnerable": False, "criteria": "cpe:2.3:o:apple:mac_os_x:-:*:*:*:*:*:*:*"},
                        {"vulnerable": False, "criteria": "cpe:2.3:h:example:appliance:-:*:*:*:*:*:*:*"},
                    ],
                },
            ],
        },
        {
            "nodes": [
                {
                    "operator": "OR",
                    "cpeMatch": [
                        {"vulnerable": True, "criteria": r"cpe:2.3:a:example:visual_c\+\+:2015:*:*:*:*:*:*:*"}
                    ],
                }
            ]
        },
    ]
    cve = parse_cve5(data)
    (agent,) = rows(cve, "example:agent")
    assert agent["platforms"] == ["mac os x"]  # the OS, not the hardware
    (escaped,) = rows(cve, r"example:visual_c\+\+")
    assert (escaped["product"], escaped["platforms"]) == ("visual_c++", [])

"""The version that fixes a finding, and the highest of several."""

from __future__ import annotations

from bgk_vuln_radar.matching.fixes import Fix, authority, first_fix, highest


def test_the_first_statement_with_a_fix_names_it() -> None:
    evidence = [
        {"feed": "rapid7_detections", "key": "oracle_linux-cve-2026-23001"},  # names none
        {"feed": "nvd", "verdict": "affected", "interval": {"status": "affected"}},
        {"feed": "oracle_oval", "fixed": "0:5.15.0-312.187.5.el9uek", "advisory": "ELSA-2026-90001"},
        {"feed": "cvelist", "interval": {"fixed": "6.1", "scheme": "semver"}},
    ]
    assert first_fix(evidence) == Fix("0:5.15.0-312.187.5.el9uek", "rpm", "ELSA-2026-90001", "oracle_oval")
    assert first_fix(evidence[3:]) == Fix("6.1", "semver", "", "cvelist")
    chrome = [{"feed": "cvelist", "interval": {"fixed": "142.0.7444.59"}}]
    assert first_fix(chrome) == Fix("142.0.7444.59", "generic", "", "cvelist")
    assert first_fix(evidence[:2]) is None


def test_the_vendors_fix_before_nvds() -> None:
    # Firefox 151 and CVE-2026-92035: NVD's ranges run ESR and the releases together.
    nvd = {"feed": "nvd", "origin": "nvd", "interval": {"introduced": "141.0", "fixed": "153.3.0"}}
    mozilla = {"feed": "cvelist", "origin": "cna", "fixed": "156"}
    assert first_fix([nvd, mozilla]) == Fix("156", "generic", "", "cvelist")
    ubuntu = {"feed": "ubuntu_oval", "fixed": "8.5.0-2ubuntu10.15"}
    assert [item["feed"] for item in sorted([nvd, mozilla, ubuntu], key=authority)] == ["ubuntu_oval", "cvelist", "nvd"]


def test_the_highest_fix_by_its_version_order() -> None:
    assert highest([("142.0.7444.59", "generic"), ("142.0.7444.134", "generic"), ("99.0", "generic")]) == (
        "142.0.7444.134"
    )
    assert highest([("5.15.0-310.184.2.el9uek", "rpm"), ("5.15.0-312.187.5.el9uek", "rpm")]) == (
        "5.15.0-312.187.5.el9uek"
    )
    assert highest([]) is None

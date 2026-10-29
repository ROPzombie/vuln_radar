"""Microsoft's Security Update Guide: which products the radar keeps, their fixes, and the KB in the reports."""

from __future__ import annotations

from bgk_vuln_radar.matching.fixes import first_fix
from bgk_vuln_radar.normalize.simple import msrc_rows, msrc_status_row
from bgk_vuln_radar.sources.base import FeedRecord, RecordProblem
from bgk_vuln_radar.sources.msrc import EDGE, product_name, records
from msrc_feed import AZURE_CVE, EDGE_CVE, OFFICE_CVE, WINDOWS_CVE, cvrf


def test_edge_and_windows_releases_as_the_cve_records_name_them() -> None:
    assert product_name("Windows 11 Version 24H2 for x64-based Systems") == "Windows 11 Version 24H2"
    assert product_name("Windows Server 2022, 23H2 Edition (Server Core installation)") == (
        "Windows Server 2022, 23H2 Edition (Server Core installation)"
    )
    assert product_name("Microsoft Edge (Chromium-based)") == EDGE
    # Left to the CVE records: they name the same builds.
    assert product_name("Microsoft SQL Server 2022 for x64-based Systems (CU27)") is None
    assert product_name("Raw Image Extension on Windows 11 Version 24H2 for x64-based Systems") is None


def test_a_month_names_edges_and_windows_fixes_with_their_kb() -> None:
    advisory = {"Title": {"Value": "ADV260001 Hardening changes for ReFS volumes on removable media"}}
    entries = [WINDOWS_CVE, EDGE_CVE, OFFICE_CVE, AZURE_CVE, advisory, {"Title": {"Value": "x"}}]
    found = list(records(cvrf("2026-Oct", "2026-10-27T07:00:00Z", entries), "2026-Oct"))
    problems = [item for item in found if isinstance(item, RecordProblem)]
    assert len(problems) == 1 and "x" in problems[0].excerpt  # a vulnerability without a CVE; the advisory is none
    records_by_cve = {record.source_id: record.payload for record in found if isinstance(record, FeedRecord)}
    kept = {cve: payload["products"] for cve, payload in records_by_cve.items()}
    # Microsoft 365 Apps get a link, not a build (their record carries the status only); Azure Linux's packages
    # are left out.
    assert kept == {
        "CVE-2026-100200": [
            # x64 and ARM64 are one release; the monthly update, not the hotpatch listed before it
            {"name": "Windows 11 Version 24H2", "fixed": "10.0.26100.9711", "kb": "KB5127648"},
            {"name": "Windows Server 2025", "fixed": "10.0.26100.33650", "kb": "KB5126646"},
        ],
        "CVE-2026-102299": [{"name": EDGE, "fixed": "154.0.4258.53", "kb": ""}],
        "CVE-2026-103000": [],
    }
    assert {cve: payload.get("status") for cve, payload in records_by_cve.items()} == {
        "CVE-2026-100200": {"exploited": True, "publicly_disclosed": False, "exploitability": "Exploitation Detected"},
        "CVE-2026-102299": None,  # Chromium's CVEs carry no status
        "CVE-2026-103000": {
            "exploited": False,
            "publicly_disclosed": True,
            "exploitability": "Exploitation More Likely",
        },
    }
    status = msrc_status_row("CVE-2026-100200", records_by_cve["CVE-2026-100200"])
    assert status == {
        "cve_id": "CVE-2026-100200",
        "exploited": True,
        "publicly_disclosed": False,
        "exploitability": "Exploitation Detected",
        "month": "2026-Oct",
    }
    assert msrc_status_row("CVE-2026-102299", records_by_cve["CVE-2026-102299"]) is None
    rows = {row["product"]: row for row in msrc_rows("CVE-2026-100200", {"products": kept["CVE-2026-100200"]})}
    windows = rows["Windows 11 Version 24H2"]
    assert (windows["key"], windows["advisory"], windows["ranges"]) == (
        "microsoft:windows 11 version 24h2",
        "KB5127648",
        [{"status": "affected", "scheme": "generic", "fixed": "10.0.26100.9711"}],
    )


def test_the_reports_name_microsofts_kb_for_a_build_the_cve_record_names() -> None:
    record = {
        "feed": "cvelist",
        "origin": "cna",
        "interval": {"scheme": "generic", "fixed": "10.0.26100.9711"},
        "advisory": "",
    }
    msrc = {"feed": "msrc", "fixed": "10.0.26100.9711", "advisory": "KB5127648"}
    found = first_fix([record, msrc])
    assert found is not None and (found.version, found.advisory) == ("10.0.26100.9711", "KB5127648")
    other = first_fix([record, {**msrc, "fixed": "10.0.26100.9999"}])  # another build: not this fix's KB
    assert other is not None and other.advisory == ""

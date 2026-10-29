"""BSI's WID advisories: the change list, what the radar keeps of an advisory, and the statements it makes."""

from __future__ import annotations

from bgk_vuln_radar.normalize.simple import wid_rows
from bgk_vuln_radar.sources.base import FeedRecord, RecordProblem
from bgk_vuln_radar.sources.bsi_wid import advisory, changes
from bsi_wid_feed import DEBIAN, DELL, OPEN_SOURCE, SECUREPOINT, csaf

ADVISORY = csaf(
    17,
    [SECUREPOINT, DELL, OPEN_SOURCE, DEBIAN],
    {
        "CVE-2026-90001": ["T050001", "T050002", "2951"],
        "CVE-2026-90002": ["T060001", "T070001", "2951"],
        "not a CVE": ["T050001"],
    },
)


def test_the_change_list_names_documents_newest_first() -> None:
    content = b'"2026/wid-sec-w-2026-4185.json","2026-10-26T23:00:00+0000"\n"2022/bsi-2022-0001.json","2022-07-14"\n'
    content += b'"../../etc/passwd","2026-10-27"\n"2026/other.json","2026-10-27"\nbroken\n'
    assert changes(content) == [
        ("2026-10-26T23:00:00+0000", "2026/wid-sec-w-2026-4185.json"),
        ("2022-07-14", "2022/bsi-2022-0001.json"),
    ]


def test_an_advisory_keeps_its_products_with_versions() -> None:
    found = advisory(ADVISORY)
    assert isinstance(found, FeedRecord) and found.source_id == "WID-SEC-W-2026-17"
    payload = found.payload
    assert (payload["severity"], payload["summary"]) == ("high", "Ein entfernter Angreifer kann Code ausführen.")
    assert payload["cves"] == ["CVE-2026-90001", "CVE-2026-90002"]
    # Debian Linux is named without a version: left out.
    assert payload["products"] == [
        {"vendor": "Securepoint", "product": "UTM", "range": "<14.1.9.2", "cves": ["CVE-2026-90001"]},
        {"vendor": "Securepoint", "product": "UTM", "range": "<12.8.7", "cves": ["CVE-2026-90001"]},
        {
            "vendor": "Dell",
            "product": "Secure Connect Gateway",
            "range": "Appliance <5.32.00.18",
            "cves": ["CVE-2026-90002"],
        },
        {"vendor": "Open Source", "product": "xz", "range": "<=5.8.2", "cves": ["CVE-2026-90002"]},
    ]
    assert advisory(csaf(18, [DEBIAN], {"not a CVE": ["2951"]})) is None  # nothing about CVEs
    assert isinstance(advisory({"document": {"tracking": {"id": "../x"}}}), RecordProblem)
    assert isinstance(advisory([]), RecordProblem)


def test_ranges_name_the_fix_per_product_and_cve() -> None:
    found = advisory(ADVISORY)
    assert isinstance(found, FeedRecord)
    rows = {(row["vuln_id"], row["key"]): row for row in wid_rows(found.source_id, found.payload)}
    utm = rows[("CVE-2026-90001", "securepoint:utm")]
    assert utm["ranges"] == [  # both branches in one statement: the matcher picks the installed one's
        {"status": "affected", "scheme": "generic", "fixed": "14.1.9.2"},
        {"status": "affected", "scheme": "generic", "fixed": "12.8.7"},
    ]
    assert (utm["feed"], utm["origin"], utm["advisory"], utm["severity"]) == (
        "bsi_wid",
        "bsi",
        "WID-SEC-W-2026-17",
        "high",
    )
    gateway = rows[("CVE-2026-90002", "dell:secure connect gateway appliance")]
    assert gateway["ranges"] == [{"status": "affected", "scheme": "generic", "fixed": "5.32.00.18"}]
    xz = rows[("CVE-2026-90002", ":xz")]  # "Open Source" is no vendor
    assert (xz["vendor"], xz["ranges"]) == (
        None,
        [{"status": "affected", "scheme": "generic", "last_affected": "5.8.2"}],
    )
    assert len(rows) == 3

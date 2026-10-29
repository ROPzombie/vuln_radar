"""A fake of NVD's CVE API 2.0, and records shaped like its own (2026-10-26).

The real API sorts by publication, pages with ``startIndex``/``resultsPerPage``,
filters by ``lastModStartDate``/``lastModEndDate``
(``2026-10-26T16:00:00.000+00:00``), and sends the whole record: the CNA's data
(``affected``, descriptions, references) beside NVD's own.
"""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

import httpx

from bgk_vuln_radar.normalize.cve5 import parse_datetime


def match(criteria: str, vulnerable: bool = True, **bounds: str) -> dict[str, Any]:
    return {"vulnerable": vulnerable, "criteria": criteria, "matchCriteriaId": "C99BB6C8-1877-4B70-B6EF", **bounds}


def node(*matches: dict[str, Any]) -> dict[str, Any]:
    return {"operator": "OR", "negate": False, "cpeMatch": list(matches)}


def metric(key: str, source: str, score: float, vector: str, severity: str | None = None) -> dict[str, Any]:
    version = {"cvssMetricV40": "4.0", "cvssMetricV31": "3.1", "cvssMetricV30": "3.0", "cvssMetricV2": "2.0"}[key]
    data: dict[str, Any] = {"version": version, "vectorString": vector, "baseScore": score}
    entry: dict[str, Any] = {"source": source, "type": "Primary" if source == "nvd@nist.gov" else "Secondary"}
    if key == "cvssMetricV2":
        entry["baseSeverity"] = severity  # CVSS 2.0 has it beside its data
    else:
        data["baseSeverity"] = severity
    return {**entry, "cvssData": data, "exploitabilityScore": 3.9, "impactScore": 6.0}


def record(
    cve_id: str,
    *,
    published: str = "2024-04-12T08:15:06.230",
    modified: str = "2026-10-20T10:00:00.000",
    status: str = "Analyzed",
    metrics: dict[str, list[dict[str, Any]]] | None = None,
    configurations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "cve": {
            "id": cve_id,
            "sourceIdentifier": "psirt@example.com",
            "published": published,
            "lastModified": modified,
            "vulnStatus": status,
            "cveTags": [],
            "descriptions": [{"lang": "en", "value": "A long description."}, {"lang": "es", "value": "..."}],
            "metrics": metrics or {},
            "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary", "description": [{"value": "CWE-77"}]}],
            "configurations": configurations or [],
            "references": [{"url": "https://example.org/advisory", "source": "psirt@example.com"}],
            "affected": [{"source": "psirt@example.com", "affectedData": [{"vendor": "Example", "product": "X"}]}],
        }
    }


PAN_OS = record(
    "CVE-2024-3400",
    metrics={
        "cvssMetricV31": [
            metric("cvssMetricV31", "psirt@paloaltonetworks.com", 10.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
            metric("cvssMetricV31", "nvd@nist.gov", 10.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "CRITICAL"),
        ]
    },
    configurations=[
        {
            "nodes": [
                node(
                    match("cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:-:*:*:*:*:*:*"),
                    match("cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:h1:*:*:*:*:*:*"),
                    match("cpe:2.3:o:paloaltonetworks:pan-os:11.1.2:h1:*:*:*:*:*:*"),
                )
            ]
        }
    ],
)
#: Log4Shell: NVD's ranges, and a Siemens firmware on its hardware (an AND, but no system).
LOG4J = record(
    "CVE-2021-44228",
    published="2021-12-10T10:15:09.143",
    modified="2026-08-11T19:33:44.513",
    metrics={
        "cvssMetricV31": [
            metric("cvssMetricV31", "nvd@nist.gov", 10.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "CRITICAL")
        ],
        "cvssMetricV2": [metric("cvssMetricV2", "nvd@nist.gov", 9.3, "AV:N/AC:M/Au:N/C:C/I:C/A:C", "HIGH")],
    },
    configurations=[
        {
            "operator": "AND",
            "nodes": [
                node(
                    match("cpe:2.3:o:siemens:6bk1602-0aa12-0tp0_firmware:*:*:*:*:*:*:*:*", versionEndExcluding="2.7.0")
                ),
                node(match("cpe:2.3:h:siemens:6bk1602-0aa12-0tp0:-:*:*:*:*:*:*:*", vulnerable=False)),
            ],
        },
        {
            "nodes": [
                node(
                    match(
                        "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
                        versionStartIncluding="2.13.0",
                        versionEndExcluding="2.15.0",
                    ),
                    match("cpe:2.3:a:apache:log4j:2.0:-:*:*:*:*:*:*"),
                )
            ]
        },
    ],
)
#: Firefox only on Windows (CVE-2007-3285): NVD writes Firefox AND Windows, Windows not vulnerable.
FIREFOX_ON_WINDOWS = record(
    "CVE-2007-3285",
    published="2007-06-20T19:30:00.000",
    modified="2026-06-16T22:41:25.250",
    status="Modified",
    metrics={"cvssMetricV2": [metric("cvssMetricV2", "nvd@nist.gov", 6.8, "AV:N/AC:M/Au:N/C:P/I:P/A:P", "MEDIUM")]},
    configurations=[
        {
            "operator": "AND",
            "nodes": [
                node(match("cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*", vulnerable=False)),
                node(
                    match("cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*", versionEndIncluding="2.0.0.4"),
                    match("cpe:2.3:a:mozilla:firefox:0.8:*:*:*:*:*:*:*"),
                ),
            ],
        }
    ],
)
#: NVD has not analysed it: the CNA's score only (in the CVE list), no configuration.
DEFERRED = record(
    "CVE-2025-2707",
    published="2025-03-24T19:15:50.963",
    status="Deferred",
    metrics={"cvssMetricV31": [metric("cvssMetricV31", "cna@vuldb.com", 6.3, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U")]},
)
REJECTED = record("CVE-2024-3892", published="2024-05-15T17:15:14.470", status="Rejected")


class FakeNvd:
    """Serves ``records`` (sorted by publication) as NVD's API does; ``fail`` answers 404 at those indexes."""

    def __init__(self, records: list[dict[str, Any]], *, fail: set[int] | None = None) -> None:
        self.records = [copy.deepcopy(r) for r in sorted(records, key=lambda r: r["cve"]["published"])]
        self.requests: list[httpx.Request] = []
        self.fail = fail or set()
        #: Called after each page with its start index: to change records while a run reads them.
        self.after_page: Callable[[int], None] = lambda index: None

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        assert (request.url.host, request.url.path) == ("services.nvd.nist.gov", "/rest/json/cves/2.0")
        query = request.url.params
        start, size = int(query["startIndex"]), int(query["resultsPerPage"])
        if start in self.fail:
            return httpx.Response(404)
        chosen = self.records
        if "lastModStartDate" in query:
            low, high = parse_datetime(query["lastModStartDate"]), parse_datetime(query["lastModEndDate"])
            assert low is not None and high is not None
            chosen = [r for r in chosen if low <= (parse_datetime(r["cve"]["lastModified"]) or low) <= high]
        page = chosen[start : start + size]
        body = {
            "resultsPerPage": len(page),
            "startIndex": start,
            "totalResults": len(chosen),
            "format": "NVD_CVE",
            "version": "2.0",
            "timestamp": "2026-10-26T19:15:21.072",
            "vulnerabilities": copy.deepcopy(page),
        }
        self.after_page(start)
        return httpx.Response(200, json=body)

    def starts(self) -> list[int]:
        return [int(r.url.params["startIndex"]) for r in self.requests]

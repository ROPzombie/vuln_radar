"""Microsoft's Security Update Guide, shaped like its CVRF v3.0 documents (checked 2026-10-27), and a fake API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import httpx

PRODUCT_TREE = {
    "Branch": [
        {
            "Type": 0,
            "Name": "Microsoft",
            "Items": [
                {
                    "Type": 1,
                    "Name": "Windows",
                    "Items": [
                        {"ProductID": "12389", "Value": "Windows 11 Version 24H2 for x64-based Systems"},
                        {"ProductID": "12390", "Value": "Windows 11 Version 24H2 for ARM64-based Systems"},
                        {"ProductID": "12400", "Value": "Windows Server 2025"},
                    ],
                },
                {
                    "Type": 1,
                    "Name": "Browser",
                    "Items": [{"ProductID": "11655", "Value": "Microsoft Edge (Chromium-based)"}],
                },
                {
                    "Type": 1,
                    "Name": "Apps",
                    "Items": [
                        {"ProductID": "11762", "Value": "Microsoft 365 Apps for Enterprise for 64-bit Systems"},
                        {
                            "ProductID": "12900",
                            "Value": "Raw Image Extension on Windows 11 Version 24H2 for x64-based Systems",
                        },
                    ],
                },
                {
                    "Type": 1,
                    "Name": "Azure Linux",
                    "Items": [{"ProductID": "20000", "Value": "azl3 kernel 6.6.157.1-1 on Azure Linux 3.0"}],
                },
            ],
        }
    ]
}


def fix(kb: str, build: str, *products: str, subtype: str = "Security Update") -> dict[str, Any]:
    return {
        "Type": 2,
        "SubType": subtype,
        "Description": {"Value": kb},
        "FixedBuild": build,
        "ProductID": list(products),
        "URL": f"https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB{kb}",
    }


def threats(
    exploited: bool, *, disclosed: bool = False, latest: str = "Exploitation More Likely"
) -> list[dict[str, Any]]:
    """Microsoft's threat entries: the exploit status (type 1) beside impact (0) and severity (3)."""
    status = f"Publicly Disclosed:{'Yes' if disclosed else 'No'};Exploited:{'Yes' if exploited else 'No'}"
    return [
        {"Type": 0, "Description": {"Value": "Elevation of Privilege"}, "ProductID": ["12389"]},
        {"Type": 3, "Description": {"Value": "Important"}, "ProductID": ["12389"]},
        {"Type": 1, "Description": {"Value": f"{status};Latest Software Release:{latest}"}, "ProductID": ["12389"]},
    ]


WINDOWS_CVE = {
    "CVE": "CVE-2026-100200",
    "Title": {"Value": "Windows Kernel Elevation of Privilege Vulnerability"},
    "Threats": threats(True, latest="Exploitation Detected"),
    "Remediations": [
        fix("5127700", "10.0.26100.9720", "12389", subtype="Security Hotpatch Update"),  # listed first
        fix("5127648", "10.0.26100.9711", "12389", "12390"),
        fix("5126646", "10.0.26100.33650", "12400"),
        fix("5127648", "2.4.36.0", "12900"),  # an extension: left to the CVE records
        {"Type": 5, "Description": {"Value": "Release Notes"}, "ProductID": ["12389"]},  # no fix
    ],
}
EDGE_CVE = {  # Chromium's: Chrome's record names Chrome only
    "CVE": "CVE-2026-102299",
    "Remediations": [fix("Release Notes", "154.0.4258.53", "11655")],
}
OFFICE_CVE = {  # a link, no build: no fix for the radar, but Microsoft's status
    "CVE": "CVE-2026-103000",
    "Threats": threats(False, disclosed=True),
    "Remediations": [fix("", "https://aka.ms/OfficeSecurityReleases", "11762")],
}
AZURE_CVE = {"CVE": "CVE-2026-104000", "Remediations": [fix("Release Notes", "6.6.158.1", "20000")]}


def cvrf(month: str, revised: str, vulnerabilities: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "DocumentTitle": {"Value": f"{month} Security Updates"},
        "DocumentTracking": {"Identification": {"ID": {"Value": month}}, "CurrentReleaseDate": revised},
        "ProductTree": PRODUCT_TREE,
        "Vulnerability": vulnerabilities,
    }


class FakeMsrc:
    """MSRC's CVRF API: the list of months, and each month's document."""

    def __init__(self, months: dict[str, tuple[datetime, str, list[dict[str, Any]]]]) -> None:
        #: month → (first released, last revised, vulnerabilities)
        self.months = months
        self.requests: list[str] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/cvrf/v3.0/")
        self.requests.append(path)
        if path == "updates":
            value = [
                {
                    "ID": month,
                    "InitialReleaseDate": released.isoformat().replace("+00:00", "Z"),
                    "CurrentReleaseDate": revised,
                    "CvrfUrl": f"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{month}",
                }
                for month, (released, revised, _) in self.months.items()
            ]
            return httpx.Response(200, json={"@odata.context": "x", "value": value})
        month = path.removeprefix("cvrf/")
        if month not in self.months:
            return httpx.Response(404)
        _, revised, vulnerabilities = self.months[month]
        return httpx.Response(200, json=cvrf(month, revised, vulnerabilities))

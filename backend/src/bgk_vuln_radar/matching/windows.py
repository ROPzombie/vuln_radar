"""Windows itself, as Rapid7 reports it and as Microsoft's CVE records name it.

Rapid7 names a machine's Windows by product and feature update: "Windows Server
2025" / "24H2", "Windows 11" / "25H2", "Windows Server 2019 Standard Edition" /
"1809", "Windows Server 2012 R2 Datacenter Edition" / "6.3". Microsoft's CVE
records make each release a product of its own ("Windows 11 Version 25H2",
"Windows Server 2019") and state builds: "10.0.26100.0" up to the fixed
"10.0.26100.6899".

The feature update tells the build line (24H2 is 10.0.26100), never the monthly
update a machine has installed. Compared as its line, a release lies in every
range of that line: such matches are only probable, and which machines lack an
update is Rapid7's to tell. So only CVEs of the last 60 days, or new in KEV,
make findings (:data:`WINDOW`, decided 2026-10-25); older ones are left to the
monthly updates and to Rapid7. Within the 60 days, a CVE that InsightVM has had
a check for a week and finds on none of the machines makes none either
(``matching/engine.py``, decided 2026-10-27).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import timedelta

from bgk_vuln_radar.normalize.keys import vp_key

#: How long a CVE on a Windows build line makes findings: about two Patch Tuesdays.
WINDOW = timedelta(days=60)
#: The reason a finding on a build line resolves when its CVE leaves the window.
OUT_OF_WINDOW = "Windows CVEs count for 60 days; Rapid7 checks the installed updates"

#: Rapid7's product names, without the edition ("Standard Edition", "Datacenter Edition", ...).
_PRODUCT = re.compile(r"^(?:microsoft\s+)?windows\s+(server\s+20\d\d(?:\s+r2)?|1[01])\b", re.IGNORECASE)
_BUILD = re.compile(r"^(\d+\.\d+\.\d+)(?:\.\d+)?$")

#: Per product, its feature updates: Microsoft's product name in CVE records, and the build line.
_RELEASES: dict[str, dict[str, tuple[str, str]]] = {
    "server 2025": {"24H2": ("Windows Server 2025", "10.0.26100")},
    "server 2022": {
        "21H2": ("Windows Server 2022", "10.0.20348"),
        "23H2": ("Windows Server 2022, 23H2 Edition (Server Core installation)", "10.0.25398"),
    },
    "server 2019": {"1809": ("Windows Server 2019", "10.0.17763")},
    "server 2016": {"1607": ("Windows Server 2016", "10.0.14393")},
    "server 2012 r2": {"6.3": ("Windows Server 2012 R2", "6.3.9600")},
    "server 2012": {"6.2": ("Windows Server 2012", "6.2.9200")},
    "11": {
        "21H2": ("Windows 11 version 21H2", "10.0.22000"),
        "22H2": ("Windows 11 version 22H2", "10.0.22621"),
        "23H2": ("Windows 11 Version 23H2", "10.0.22631"),
        "24H2": ("Windows 11 Version 24H2", "10.0.26100"),
        "25H2": ("Windows 11 Version 25H2", "10.0.26200"),
    },
    "10": {
        "1507": ("Windows 10 Version 1507", "10.0.10240"),
        "1607": ("Windows 10 Version 1607", "10.0.14393"),
        "1809": ("Windows 10 Version 1809", "10.0.17763"),
        "21H2": ("Windows 10 Version 21H2", "10.0.19044"),
        "22H2": ("Windows 10 Version 22H2", "10.0.19045"),
    },
}


@dataclass(frozen=True, slots=True)
class WindowsRelease:
    """A machine's Windows as Microsoft's CVE records name it."""

    #: Microsoft's product name, e.g. "Windows 11 Version 24H2".
    product: str
    #: Compared with the records' builds: the build line ("10.0.26100"), or the whole build if reported.
    build: str
    #: The feature update as reported ("24H2"); empty if a build was reported instead.
    feature: str = ""

    @property
    def key(self) -> str | None:
        return vp_key("Microsoft", self.product)

    @property
    def exact(self) -> bool:
        """Whether the build includes the monthly update (its fourth part)."""
        return self.build.count(".") >= 3

    @property
    def note(self) -> str:
        """Why a match on the build line stays open."""
        build = f"{self.feature} is build {self.build}" if self.feature else f"build {self.build}"
        return f"{build}; the inventory does not show the installed monthly update"


def is_windows(vendor: str, product: str) -> bool:
    """Whether an OS entry is Windows, whether its release is known or not."""
    return vendor.strip().lower() == "microsoft" and "windows" in product.lower()


def windows_release(vendor: str, product: str, version: str) -> WindowsRelease | None:
    """Microsoft's product and the build to compare for a Windows OS entry; None for an unknown release."""
    if vendor.strip().lower() != "microsoft" or (match := _PRODUCT.match(product.strip())) is None:
        return None
    releases = _RELEASES.get(" ".join(match.group(1).lower().split()), {})
    reported = version.strip().upper()
    if reported in releases:
        name, line = releases[reported]
        return WindowsRelease(name, line, reported)
    if (build := _BUILD.match(reported)) is not None:
        for name, line in releases.values():
            if line == build.group(1):
                return WindowsRelease(name, reported)
    return None

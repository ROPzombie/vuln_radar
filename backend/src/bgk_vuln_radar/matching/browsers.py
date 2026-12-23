"""Browsers: their CVEs make findings for 60 days.

An outdated browser is affected by every CVE since its build, and each of its
versions on a site is a software entry that gets them all. On 2026-12-09, 187
entries of three browsers made 406,000 of one site's 451,000 findings, and one
update of a browser resolves thousands of them. The radar is the early
warning: of a browser it reports the CVEs of the last 60 days and those new in
KEV, as on a Windows build line (``matching/windows.py``). Whether a machine
runs a version older than that is the scanner's question, which InsightVM
answers per machine (decided 2026-12-09).

The window is for products that are released every few weeks with dozens of
CVEs each, in many versions side by side. Another product that behaves so
(counted on a site, not guessed) is a line in :data:`BROWSERS`.
"""

from __future__ import annotations

from collections.abc import Iterable
from functools import lru_cache

from bgk_vuln_radar.identity.normalize import canonical

#: The reason a browser's finding resolves when its CVE leaves the window.
BROWSER_OUT_OF_WINDOW = "Browser CVEs count for 60 days; Rapid7 checks the installed version"

#: Canonical names (``identity/normalize.py``) of the products the window is for, as the vulnerability
#: data names them. Edge is Chromium's: Microsoft's records, NVD and CISA name it in three ways
#: (``identity/seeds.py``).
BROWSERS = frozenset(
    {
        ("google", "chrome"),
        ("microsoft", "edge"),
        ("microsoft", "edge (chromium-based)"),
        ("microsoft", "edge chromium"),
        ("mozilla", "firefox"),
        ("mozilla", "firefox esr"),
    }
)


@lru_cache(maxsize=4096)
def _names_a_browser(key: str) -> bool:
    vendor, _, product = key.partition(":")
    name = canonical(vendor, product)
    return (name.vendor, name.product) in BROWSERS


def is_browser(lookups: Iterable[tuple[str, str]]) -> bool:
    """Whether software looked up under these keys is one of the browsers: by the products it was
    identified as, so that a site's mapping rule for an odd name counts too.

    >>> is_browser([("vp", "google:chrome"), ("cpe", "google:chrome")])
    True
    >>> is_browser([("cpe", "microsoft:edge_chromium")])
    True
    >>> is_browser([("vp", "google:chrome os")]), is_browser([("distro", "ubuntu:22.04/firefox")])
    (False, False)
    """
    return any(key_type in ("vp", "cpe") and _names_a_browser(key) for key_type, key in lookups)

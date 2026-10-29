"""The version that fixes a finding, and the highest of several: what one update resolves.

A finding's evidence holds the statements that decided it (``matching/engine.py``).
The first one that names a fix gives the finding's fixed version, with the version
order to compare it by: a distribution's own for its advisories, the generic one
for the others. The distribution's statements come first, then the vendor's (its
CVE record, Microsoft's update guide), then the others' (an ADP's, BSI's, NVD's):
NVD's ranges for Firefox run the releases and ESR together, so its fix for
Firefox 151 is ESR 153.3, where Mozilla's record says 156. InsightVM's detection
names none. The findings list, its view by software entry and the mails take the
fix the same way.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from bgk_vuln_radar.matching.versions import compare
from bgk_vuln_radar.normalize.ranges import numeric_prefix

#: The evidence of a detection by InsightVM (from the Rapid7 import, not a feed); it names no fix.
RAPID7_DETECTIONS = "rapid7_detections"
#: The distributions' feeds, with the version order of their fixes; the others' is generic.
SCHEMES = {"ubuntu_oval": "deb", "oracle_oval": "rpm", "almalinux_oval": "rpm"}


@dataclass(frozen=True, slots=True)
class Fix:
    version: str
    scheme: str
    #: The distribution's advisory that names it ("ELSA-2026-89757"), or "".
    advisory: str = ""
    #: The feed of the statement that names it.
    feed: str = ""


def fixed_in(item: Mapping[str, Any]) -> str | None:
    """The fixed version a statement names, if it names one."""
    fixed = item.get("fixed") or (item.get("interval") or {}).get("fixed")
    return str(fixed) if fixed else None


def authority(item: Mapping[str, Any]) -> int:
    """Whose fix counts first (see above): the distribution's, the vendor's, the others', NVD's. A matching
    stores a finding's statements in this order, so the first one with a fix names it everywhere."""
    feed = str(item.get("feed"))
    if feed in SCHEMES:
        return 0
    if feed == "msrc" or (feed == "cvelist" and str(item.get("origin", "")).startswith("cna")):
        return 1
    return 3 if feed == "nvd" else 2


def first_fix(evidence: Iterable[Mapping[str, Any]]) -> Fix | None:
    """The fix of the first statement that names one; its advisory, or that of another statement naming the same
    fix (Microsoft's KB article for a build its CVE record names, ``sources/msrc.py``)."""
    named = [(item, fixed) for item in evidence if item.get("feed") != RAPID7_DETECTIONS and (fixed := fixed_in(item))]
    if not named:
        return None
    named.sort(key=lambda pair: authority(pair[0]))  # findings matched before the order was kept
    item, fixed = named[0]
    scheme = (item.get("interval") or {}).get("scheme") or SCHEMES.get(str(item.get("feed")), "generic")
    advisory = str(item.get("advisory") or "") or next(
        (str(other["advisory"]) for other, build in named[1:] if build == fixed and other.get("advisory")), ""
    )
    return Fix(fixed, scheme, advisory, str(item.get("feed") or ""))


def no_fix_yet(evidence: Iterable[Mapping[str, Any]]) -> bool:
    """Whether a distribution's statement decided the finding, and none names a fix: the distribution has
    none yet for the installed release."""
    items = list(evidence)
    return first_fix(items) is None and any(item.get("feed") in SCHEMES for item in items)


def highest(fixes: Sequence[tuple[str, str]]) -> str | None:
    """The highest of (fixed version, scheme); versions that cannot be compared with it are passed over.

    An outdated Chrome has hundreds of fixes: the generic ones are narrowed to those with the highest leading
    numbers first, and only these compared by the scheme's rules.
    """
    generic = [fixed for fixed, scheme in fixes if scheme == "generic"]
    if generic:
        top = max(numeric_prefix(fixed) for fixed in generic)
        fixes = [(f, "generic") for f in generic if numeric_prefix(f) == top] + [
            (fixed, scheme) for fixed, scheme in fixes if scheme != "generic"
        ]
    best: tuple[str, str] | None = None
    for fixed, scheme in fixes:
        if best is None or (compare(fixed, best[0], scheme) or 0) > 0:
            best = (fixed, scheme)
    return best[0] if best else None

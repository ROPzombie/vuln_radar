"""Version statements of CVE records, as intervals (see ``models.VulnAffected``).

Feeds state versions in many ways, and some statements are not versions at all
("https://aka.ms/OfficeSecurityReleases", "b32", "log4j-core*"). Whatever is
not understood is never guessed: the entry is marked ``unparseable`` with the
reason, and a match on it can only be *probable*. Three things are understood
on top of plain versions: placeholders that state no version ("n/a" in about
150,000 legacy records), whole-string ranges in prose ("42.00 and prior",
"All versions < V4.1.4", "9.0.0.M1 to 9.0.17"), and a capital "V" prefix
(Siemens). Versions are kept as written; the matcher drops a "v"/"V" prefix
when it compares.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from bgk_vuln_radar.normalize.cpe import Cpe

STATUSES = frozenset({"affected", "unaffected", "unknown"})
#: A version starts with a digit (optionally after a "v" or "V") and contains no blanks.
_VERSION = re.compile(r"^[vV]?\d[0-9A-Za-z.+_~:\-]*$")
#: Statements that carry no version information (legacy records say "n/a").
_NO_VERSION = frozenset(
    {"n/a", "na", "n.a.", "unspecified", "unknown", "-", "?", "various", "none", "not applicable", "tbd"}
    | {"see references", "see advisory", "see description", "see below", "see notes"}
)
#: Lower bounds that mean "from the earliest version on".
_OPEN_LOWER = frozenset({"", "0", "*", "all", "all versions"} | _NO_VERSION)
_V = r"(?P<v>[vV]?\d\S*)"
#: A git commit, whatever the record calls its version type (about 1,000 entries say none).
_COMMIT = re.compile(r"^(?=.*[a-f])[0-9a-f]{12,40}$")
#: NetScaler (records by Citrix, Cloud Software Group or NetScaler, one even "NetSclaer")
#: writes "release 14.1, builds below 8.50" as version 14.1, lessThan 8.50, versionType
#: "patch": the bound is version "14.1-8.50". Other CNAs use "patch" for ordinary ranges
#: (2.6.0 to 2.6.10), so the reading is limited to NetScaler's products and its format.
_NETSCALER_VENDORS = frozenset({"citrix", "netscaler", "netsclaer", "cloud software group"})
_NETSCALER_PRODUCTS = re.compile(r"\b(?:adc|gateway|netscaler|sdx|console|agent)\b")
_NETSCALER_RELEASE = re.compile(r"^\d+\.\d+$")
_NETSCALER_BUILD = re.compile(r"^\d+\.\d+$")
#: Ranges written as prose, understood only if the whole statement matches.
_WORD = r"(?:(?:version|ver\.?)\s*)?"  # Intel: "before version 23.20.0"
_PROSE_RANGES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(rf"^(?:all versions\s*)?(?:<|before|prior to|earlier than)\s*{_WORD}{_V}$", re.IGNORECASE),
        "fixed",
    ),
    (
        re.compile(rf"^(?:all versions\s*)?(?:<=|\u2264|up to|through)\s*{_WORD}{_V}(?:\s+inclusive)?$", re.IGNORECASE),
        "last_affected",
    ),
    (re.compile(rf"^{_V}\s+(?:and|or)\s+(?:prior|earlier|below|lower|older|before)$", re.IGNORECASE), "last_affected"),
    (re.compile(rf"^(?:all versions\s*)?(?:>=|\u2265|from)\s*{_V}$", re.IGNORECASE), "introduced"),
    (re.compile(rf"^{_V}\s+(?:and|or)\s+(?:later|above|higher|newer|after)$", re.IGNORECASE), "introduced"),
)
_TO = r"(?P<to>[vV]?\d\S*)"
#: Both ends, inclusive: "9.0.0.M1 to 9.0.17" (Apache's older records), "from 2.0 through 2.4.1",
#: "1.0 - 1.5", "between 3.0 and 3.2". Without "between", "and" joins two versions, not a range.
_PROSE_SPANS = (
    re.compile(
        rf"^(?:from\s+)?{_WORD}{_V}\s+(?:to|through|thru|-|\u2013)\s+{_WORD}{_TO}(?:\s+inclusive)?$", re.IGNORECASE
    ),
    re.compile(rf"^between\s+{_WORD}{_V}\s+and\s+{_WORD}{_TO}(?:\s+inclusive)?$", re.IGNORECASE),
)
#: CVE ``versionType`` (case-insensitive) → version scheme of the comparison.
_SCHEMES = {
    "semver": "semver",
    "python": "pypi",
    "pypi": "pypi",
    "maven": "maven",
    "rpm": "rpm",
    "deb": "deb",
    "dpkg": "deb",
    "debian": "deb",
    "npm": "npm",
    "gem": "gem",
    "rubygems": "gem",
    "nuget": "nuget",
    "go": "golang",
    "golang": "golang",
    "composer": "composer",
    "cargo": "cargo",
}
#: Without a usable ``versionType``, the registry decides.
_PURL_SCHEMES = {
    "pypi": "pypi",
    "npm": "npm",
    "maven": "maven",
    "golang": "golang",
    "cargo": "cargo",
    "gem": "gem",
    "composer": "composer",
    "nuget": "nuget",
}
_MAX_PROBLEMS_IN_NOTE = 3


def is_version(value: object) -> bool:
    return isinstance(value, str) and len(value) <= 100 and bool(_VERSION.match(value.strip()))


#: One comparison of a range written as comparisons: ">=4.0.0", "<4.0.6", "=3.6.0" (GitLab's records).
_COMPARISON = re.compile(r"^(>=|<=|>|<|==?)\s*([vV]?\d\S*)$")
_COMPARISON_BOUNDS = {">=": "introduced", ">": "introduced_after", "<": "fixed", "<=": "last_affected"}
_LOWER_BOUNDS = ("introduced", "introduced_after")
_UPPER_BOUNDS = ("fixed", "last_affected")


def comparison_range(text: str) -> dict[str, str] | None:
    """``{"introduced": "4.0.0", "fixed": "4.0.6"}`` for ">=4.0.0, <4.0.6"; None unless the whole text is one."""
    bounds: dict[str, str] = {}
    for part in text.split(","):
        match = _COMPARISON.match(part.strip())
        if match is None or not is_version(match.group(2)):
            return None
        operator, version = match.groups()
        bounds[_COMPARISON_BOUNDS.get(operator, "exact")] = version
    lows = [bounds[b] for b in _LOWER_BOUNDS if b in bounds]
    highs = [bounds[b] for b in _UPPER_BOUNDS if b in bounds]
    parts = len(text.split(","))
    if len(bounds) != parts or len(lows) > 1 or len(highs) > 1 or ("exact" in bounds and parts > 1):
        return None  # two lower or two upper bounds, or an exact version with more
    if lows and highs and inverted(lows[0], highs[0]):
        return None
    return bounds


def prose_range(text: str) -> dict[str, str] | None:
    """``{"last_affected": "42.00"}`` for "42.00 and prior", ``{"introduced": "9.0.0.M1", "last_affected":
    "9.0.17"}`` for "9.0.0.M1 to 9.0.17"; None unless the whole text is a range."""
    for pattern, bound in _PROSE_RANGES:
        match = pattern.match(text.strip())
        if match and is_version(match.group("v")):
            return {bound: match.group("v")}
    for span in _PROSE_SPANS:
        if (match := span.match(text.strip())) is not None:
            return _span(match.group("v"), match.group("to"))
    return None


def _span(start: str, end: str) -> dict[str, str] | None:
    """The bounds of "start to end": "9.0.x" as an end is its whole branch, "2.x" as a start its beginning."""
    lower = _branch_start(start)
    key, bound = ("fixed", _wildcard_bound(end)) if end.endswith((".*", ".x", ".X")) else ("last_affected", end)
    if bound is None or not is_version(lower) or not is_version(bound) or inverted(lower, bound):
        return None
    return {"introduced": lower, key: bound}


def natural_key(version: str) -> tuple[tuple[int, int | str], ...]:
    """Orders versions of one product well enough to sort a record's own ``changes``."""
    tokens = re.findall(r"\d+|[A-Za-z]+", version.strip().lstrip("vV"))
    return tuple((0, int(token)) if token.isdigit() else (1, token) for token in tokens)


def numeric_prefix(version: str) -> tuple[int, ...]:
    """The leading numbers of a version, before any suffix: "V8.3.102-CE" → (8, 3, 102),
    "22.2R3-S2" → (22, 2) (Junos), "1.27.0-rc.3" → (1, 27); trailing zeros dropped.

    Only for the sanity check of a range's bounds, which must not depend on how
    a vendor orders suffixes: equal prefixes ("1.0.0-rc1" to "1.0.0") are fine.
    """
    release = re.split(r"[-+~_ ]", version.strip().lstrip("vV"), maxsplit=1)[0]
    numbers = []
    for part in release.split("."):
        digits = re.match(r"\d+", part)
        if digits is None:
            break
        numbers.append(int(digits.group()))
        if digits.end() < len(part):  # "2R3": the 2 counts, the rest is a suffix
            break
    while numbers and numbers[-1] == 0:
        numbers.pop()
    return tuple(numbers)


def inverted(lower: str, upper: str) -> bool:
    """The upper bound clearly lies below the lower one (records do contradict themselves).

    Without leading numbers on both sides ("2:1.2.3", "r42p0") there is nothing to judge.
    """
    low, high = numeric_prefix(lower), numeric_prefix(upper)
    return bool(low and high) and high < low


def _branch_start(value: str) -> str:
    """A lower bound "16.1.x" (or "13.x", "6.3.*") means the start of that branch: "16.1"."""
    match = re.match(r"^(.*\d)\.[xX*]$", value)
    return match.group(1) if match else value


def scheme_for(version_type: object, purl_type: str | None) -> str:
    if isinstance(version_type, str):
        if version_type.strip().lower() in ("git", "commit-hash"):
            return "git"
        scheme = _SCHEMES.get(version_type.strip().lower())
        if scheme:
            return scheme
    return _PURL_SCHEMES.get(purl_type or "", "generic")


@dataclass(frozen=True, slots=True)
class Ranges:
    intervals: list[dict[str, str]] = field(default_factory=list)
    quality: str = "missing"
    note: str | None = None


def _wildcard_bound(value: str) -> str | None:
    """``6.6.*`` → ``6.7``: the least version above the wildcard branch."""
    prefix = value[:-2]
    if not is_version(prefix):
        return None
    match = re.search(r"(\d+)(?!.*\d)", prefix)
    if match is None:
        return None
    return prefix[: match.start()] + str(int(match.group(1)) + 1)


def _upper(less_than: object, less_or_equal: object) -> tuple[str, str] | str | None:
    """The upper bound as (key, version), None for an open range, or a problem text."""
    key, value = ("fixed", less_than) if less_than is not None else ("last_affected", less_or_equal)
    text = str(value).strip()
    if text == "*":
        return None
    if text.endswith((".*", ".x", ".X")):
        bound = _wildcard_bound(text)
        return ("fixed", bound) if bound else f"upper bound {text!r} is not a version"
    if is_version(text):
        return key, text
    return f"upper bound {text!r} is not a version"


def _is_netscaler(vendor: object, product: object) -> bool:
    if not isinstance(vendor, str) or not isinstance(product, str):
        return False
    return vendor.strip().lower() in _NETSCALER_VENDORS and bool(_NETSCALER_PRODUCTS.search(product.lower()))


def cve5_ranges(
    versions: object,
    default_status: object,
    purl_type: str | None = None,
    *,
    vendor: object = None,
    product: object = None,
) -> Ranges:
    """Intervals from a CVE 5 ``affected[].versions`` list (``vendor`` and ``product`` for vendor quirks)."""
    default = default_status if default_status in STATUSES else None
    netscaler = _is_netscaler(vendor, product)
    if not isinstance(versions, list) or not versions:
        return Ranges(quality="all" if default == "affected" else "missing")

    intervals: list[dict[str, str]] = []
    problems: list[str] = []
    git_entries = 0
    for item in versions:
        if not isinstance(item, dict):
            problems.append("an entry is not an object")
            continue
        status = item.get("status")
        if status not in STATUSES:
            problems.append(f"status {status!r}")
            continue
        scheme = scheme_for(item.get("versionType"), purl_type)
        start = str(item.get("version", "")).strip()
        less_than, less_or_equal = item.get("lessThan"), item.get("lessThanOrEqual")
        if scheme == "git" or any(_COMMIT.match(str(v).strip()) for v in (start, less_than, less_or_equal) if v):
            git_entries += 1
            continue

        if less_than is None and less_or_equal is None:
            if start.lower() in ("*", "all", "all versions"):
                intervals.append({"status": status, "scheme": scheme})
            elif start.lower() in _NO_VERSION:
                continue  # says nothing about versions; not a problem either
            elif is_version(start):
                intervals.append({"status": status, "scheme": scheme, "exact": start})
            elif bounds := prose_range(start) or comparison_range(start):
                intervals.append({"status": status, "scheme": scheme, **bounds})
            else:
                problems.append(f"version {start!r} is not a version")
            continue

        bound = str(less_than if less_than is not None else less_or_equal).strip().lower()
        if start.lower() in _OPEN_LOWER and (bound in _NO_VERSION or bound == "null"):
            continue  # Adobe: "unspecified" up to "None", next to the real range
        lower = None if start.lower() in _OPEN_LOWER else _branch_start(start)
        if lower is not None and not is_version(lower):
            problems.append(f"version {start!r} is not a version")
            continue
        changes = _changes(item.get("changes"))
        if isinstance(changes, str):
            problems.append(changes)
            continue
        upper = _upper(less_than, less_or_equal)
        if isinstance(upper, str):
            # "log4j-core*" and the like: if the last change already ends the
            # affected part, the bound does not matter.
            if changes and changes[-1][1] == "unaffected":
                upper = None
                changes = [*changes[:-1], (changes[-1][0], "")]
            else:
                problems.append(upper)
                continue
        if (
            netscaler
            and lower is not None
            and upper is not None
            and str(item.get("versionType", "")).lower() == "patch"
            and _NETSCALER_BUILD.match(upper[1])
        ):
            if not _NETSCALER_RELEASE.match(lower):
                # FIPS and NDcPP editions ("13.1-FIPS", builds below 37.164) are lines of their own.
                problems.append(f"NetScaler edition {lower!r} with build {upper[1]!r}")
                continue
            upper = (upper[0], f"{lower}-{upper[1]}")
        if lower is not None and upper is not None and upper[0] == "fixed" and lower == upper[1]:
            # The fix named twice ("version": "152.0.7977.65", "lessThan": "152.0.7977.65": Google's
            # Chrome records, 4,315 of 6,038 such CVEs on 2026-10-26): empty by the letter of the
            # schema, everything before the fix by intent.
            lower = None
        if lower is not None and upper is not None and inverted(lower, upper[1]):
            problems.append(f"upper bound {upper[1]!r} is below the lower bound {lower!r}")
            continue
        intervals.extend(_segments(status, scheme, lower, upper, _inside(changes, lower, upper)))

    if problems:
        note = "; ".join(problems[:_MAX_PROBLEMS_IN_NOTE])
        return Ranges(intervals, "unparseable", note)
    if not intervals:
        if git_entries:
            return Ranges([], "unparseable", "only git commit ranges")
        return Ranges(quality="all" if default == "affected" else "missing")
    return Ranges(intervals, "range", "git commit ranges ignored" if git_entries else None)


def _inside(changes: list[tuple[str, str]], lower: str | None, upper: tuple[str, str] | None) -> list[tuple[str, str]]:
    """The changes within the range; some records put one beyond its end ("≤ 1.12.2, unaffected at 1.12.3")."""
    kept = []
    for at, status in changes:
        key = natural_key(at)
        if lower is not None and key <= natural_key(lower):
            continue
        if upper is not None and status:
            bound = natural_key(upper[1])
            if key > bound or (key == bound and upper[0] == "fixed"):
                continue
        kept.append((at, status))
    return kept


def _changes(value: object) -> list[tuple[str, str]] | str:
    """A range's status changes, sorted; or a problem text."""
    if value is None:
        return []
    if not isinstance(value, list):
        return "changes is not a list"
    changes = []
    for change in value:
        at = change.get("at") if isinstance(change, dict) else None
        status = change.get("status") if isinstance(change, dict) else None
        if not is_version(at) or status not in STATUSES:
            return f"change {change!r} is not understood"
        changes.append((str(at).strip(), str(status)))
    return sorted(changes, key=lambda c: natural_key(c[0]))


def _segments(
    status: str,
    scheme: str,
    lower: str | None,
    upper: tuple[str, str] | None,
    changes: list[tuple[str, str]],
) -> list[dict[str, str]]:
    """Split [lower, upper) at each change; a segment's status is the latest change before it.

    A change with an empty status ends the described part (see the bound rescue above).
    """
    points: list[tuple[str | None, str]] = [(lower, status), *changes]
    segments = []
    for index, (start, segment_status) in enumerate(points):
        if not segment_status:
            break
        interval = {"status": segment_status, "scheme": scheme}
        if start is not None:
            interval["introduced"] = start
        if index + 1 < len(points):
            interval["fixed"] = points[index + 1][0] or ""
        elif upper is not None:
            interval[upper[0]] = upper[1]
        segments.append(interval)
    return segments


def cpe_match_ranges(match: dict[str, Any], cpe: Cpe) -> Ranges:
    """Intervals from a vulnerable ``cpeMatch`` (CVE ``cpeApplicability``, NVD configurations)."""
    bounds = {
        "introduced": match.get("versionStartIncluding"),
        "introduced_after": match.get("versionStartExcluding"),
        "fixed": match.get("versionEndExcluding"),
        "last_affected": match.get("versionEndIncluding"),
    }
    given = {key: str(value).strip() for key, value in bounds.items() if value not in (None, "")}
    if given:
        bad = [f"{key} {value!r} is not a version" for key, value in given.items() if not is_version(value)]
        low = given.get("introduced") or given.get("introduced_after")
        high = given.get("fixed") or given.get("last_affected")
        if not bad and low and high and inverted(low, high):
            bad = [f"upper bound {high!r} is below the lower bound {low!r}"]
        if bad:
            return Ranges([], "unparseable", "; ".join(bad))
        return Ranges([{"status": "affected", "scheme": "generic", **given}], "range")
    if cpe.version in ("*", ""):
        return Ranges([{"status": "affected", "scheme": "generic"}], "all")
    if cpe.version == "-":
        return Ranges(quality="missing", note="the CPE has no version")
    if not is_version(cpe.version):
        return Ranges(quality="unparseable", note=f"CPE version {cpe.version!r} is not a version")
    note = f"update {cpe.update}" if cpe.update not in ("*", "-", "") else None
    return Ranges([{"status": "affected", "scheme": "generic", "exact": cpe.version}], "range", note)

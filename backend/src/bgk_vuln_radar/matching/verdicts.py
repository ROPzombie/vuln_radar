"""Is an installed version affected? The verdict of one statement, and of all statements together.

A statement is one ``vuln_affected`` row (or one ``kernel_affected`` row): what
one feed says about one product and one vulnerability. Two kinds:

- **Ranges of a CVE record** (CNA, ADP, ``cpeApplicability``): intervals with a
  status. An explicit "unaffected" interval wins; a version in no interval has
  the record's default status, and is not affected without one. A product
  that lists only versions that are not affected is affected in the others:
  Mozilla's records say "unaffected from 156" and "153.3 within 153.x", and
  nothing else, for a CVE that Firefox 156 and ESR 153.3 fix. Its fix is the
  one on the installed version's own line (153.3 for ESR 153.2), else the one
  open towards newer versions (156 for Firefox 151). A version
  newer than every listed one (where an affected interval ends, where an
  unaffected one starts) is not affected even where the default says so:
  Adobe's records list "≤ 24.005.20307" with the default "affected", which
  would make every later Reader affected by every old CVE. Several open
  intervals of one product ("< 14.1-73.41", "< 13.1-64.28", as NetScaler
  writes them) apply to their own branch: the installed version is compared
  with the interval whose bound shares most of its leading numbers, else a
  fixed 13.1 build would count as "below 14.1-73.41".
- **Distro advisories:** the intervals are alternative builds of one fix (for
  el9_5 and el9_6, or the archive's and Ubuntu Pro's). The installed version
  is compared with the build of its own minor release, else with the earliest
  one; a version stream ("5.15.0" for a UEK kernel) limits a fix to it. No
  fixed version: affected (or "might be", for Ubuntu) with no fix yet.

All statements on one vulnerability count together: "affected" from any of
them wins; otherwise a definite "not affected" from a fully understood
statement wins over "unknown" from one that was not understood. (The kernel
CNA, for one, writes git ranges and version ranges as separate items.)
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import cmp_to_key
from typing import Any

from bgk_vuln_radar.matching.distros import dist_tag
from bgk_vuln_radar.matching.versions import compare

AFFECTED = "affected"
NOT_AFFECTED = "not_affected"
UNKNOWN = "unknown"

_NUMBERS = re.compile(r"\d+")
_LOWER = ("introduced", "introduced_after")
_UPPER = ("fixed", "last_affected")
#: An interval's status → the verdict for a version inside it.
_INSIDE = {"affected": AFFECTED, "unaffected": NOT_AFFECTED, "unknown": UNKNOWN}


@dataclass(frozen=True, slots=True)
class Statement:
    """What one feed says about one product and one vulnerability."""

    feed: str
    key: str
    ranges: list[dict[str, str]]
    quality: str = "range"
    default_status: str | None = None
    distro: bool = False
    origin: str = ""
    advisory: str | None = None
    severity: str | None = None
    note: str | None = None
    #: The OS families it is limited to (``matching/systems.py``); empty for any.
    systems: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class Outcome:
    verdict: str
    #: The statement was fully understood, so its verdict is definite.
    clean: bool
    #: Evidence for the "why matched" panel.
    detail: dict[str, Any] = field(default_factory=dict)


def _bound_ok(order: int, bound: str) -> bool:
    if bound == "introduced":
        return order >= 0
    if bound == "introduced_after":
        return order > 0
    if bound == "fixed":
        return order < 0
    return order <= 0  # last_affected


def in_interval(installed: str, interval: dict[str, str]) -> bool | None:
    """Whether ``installed`` lies in ``interval``; None if a comparison cannot be made."""
    scheme = interval.get("scheme", "generic")
    if interval.get("exact"):
        order = compare(installed, interval["exact"], scheme)
        return None if order is None else order == 0
    for bound in (*_LOWER, *_UPPER):
        value = interval.get(bound)
        if not value:
            continue
        order = compare(installed, value, scheme)
        if order is None:
            return None
        if not _bound_ok(order, bound):
            return False
    return True


def _common_prefix(installed: str, bound: str) -> int:
    count = 0
    for a, b in zip(_NUMBERS.findall(installed), _NUMBERS.findall(bound), strict=False):
        if int(a) != int(b):
            break
        count += 1
    return count


def _branch(installed: str, intervals: list[dict[str, str]]) -> list[dict[str, str]]:
    """Keep only the installed version's branch among several open intervals."""
    open_ended = [
        i
        for i in intervals
        if i.get("status") == AFFECTED
        and not i.get("exact")
        and not any(i.get(b) for b in _LOWER)
        and any(i.get(b) for b in _UPPER)
    ]
    if len(open_ended) < 2:
        return intervals
    scores = [_common_prefix(installed, i.get("fixed") or i.get("last_affected") or "") for i in open_ended]
    best = max(scores)
    if best == 0:
        return intervals  # no branch shares even the first number: all of them apply
    dropped = {id(i) for i, score in zip(open_ended, scores, strict=True) if score < best}
    return [i for i in intervals if id(i) not in dropped]


def _start(interval: dict[str, str]) -> str | None:
    """Where an unaffected interval starts: its first fixed version."""
    return interval.get("introduced") or interval.get("exact")


def _beyond_all(installed: str, intervals: list[dict[str, str]]) -> bool:
    """Whether ``installed`` is newer than every version the intervals name: past where each affected one
    ends, at or past where each unaffected one starts (one open below, "before 5.10", names none)."""
    named = False
    for interval in intervals:
        scheme = interval.get("scheme", "generic")
        if interval.get("status", AFFECTED) == "unaffected":
            if (start := _start(interval)) is None:
                continue
            order = compare(installed, start, scheme)
            if order is None or order < 0:
                return False
            named = True
            continue
        end = interval.get("fixed") or interval.get("last_affected") or interval.get("exact")
        if not end:
            return False  # open towards newer versions
        order = compare(installed, end, scheme)
        if order is None or order < 0 or (order == 0 and not interval.get("fixed")):
            return False
        named = True
    return named


def _line_length(version: str) -> int:
    """How many leading numbers name a version line: ``8.2`` and ``8.2.0`` two, ``0`` none."""
    numbers = [int(n) for n in _NUMBERS.findall(version)]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    return len(numbers)


def _fixed_in_line(installed: str, intervals: list[dict[str, str]]) -> str | None:
    """The fix of the installed version's own line, where the record lists that line as affected up to a
    fix and ``installed`` is at or past it. PHP's records (CVE-2024-4577) list "8.1.*" below 8.1.29, "8.2.*"
    below 8.2.20 and "8.3.*" below 8.3.8 with the default "affected": the default is meant for the lines
    they do not name, not for 8.2.35."""
    for interval in intervals:
        introduced, fixed = interval.get("introduced"), interval.get("fixed")
        if interval.get("status", AFFECTED) != AFFECTED or not introduced or not fixed:
            continue
        if _common_prefix(installed, introduced) < _line_length(introduced):
            continue
        order = compare(installed, fixed, interval.get("scheme", "generic"))
        if order is not None and order >= 0:
            return fixed
    return None


def _next_fix(installed: str, intervals: list[dict[str, str]]) -> str | None:
    """The fix of ``installed`` among the unaffected versions above it: on its own line (most leading numbers
    in common), else the one open towards newer versions, else the nearest."""
    above = []
    for interval in intervals:
        start = _start(interval) if interval.get("status") == "unaffected" else None
        if start is not None and (compare(installed, start, interval.get("scheme", "generic")) or 0) < 0:
            above.append(interval)
    if not above:
        return None
    scores = [_common_prefix(installed, _start(i) or "") for i in above]
    if (best := max(scores)) > 0:
        candidates = [i for i, score in zip(above, scores, strict=True) if score == best]
    else:
        candidates = [i for i in above if not any(i.get(b) for b in _UPPER)] or above

    def order(a: dict[str, str], b: dict[str, str]) -> int:
        return compare(_start(a) or "", _start(b) or "", a.get("scheme", "generic")) or 0

    return _start(min(candidates, key=cmp_to_key(order)))


def evaluate_cve(installed: str, statement: Statement) -> Outcome:
    """The verdict of a CVE record's ranges for ``installed``."""
    if statement.quality == "missing":
        return Outcome(UNKNOWN, False, {"note": statement.note or "the record states no versions"})
    hits: dict[str, list[dict[str, str]]] = {AFFECTED: [], NOT_AFFECTED: [], UNKNOWN: []}
    inconclusive: list[dict[str, str]] = []
    for interval in _branch(installed, statement.ranges):
        inside = in_interval(installed, interval)
        if inside is None:
            inconclusive.append(interval)
        elif inside:
            hits[_INSIDE.get(interval.get("status", ""), UNKNOWN)].append(interval)
    clean = statement.quality in ("range", "all")
    if hits[NOT_AFFECTED]:
        return Outcome(NOT_AFFECTED, True, {"interval": hits[NOT_AFFECTED][0]})
    if hits[AFFECTED]:
        return Outcome(AFFECTED, clean, {"interval": hits[AFFECTED][0]})
    if hits[UNKNOWN] or inconclusive:
        interval = (hits[UNKNOWN] or inconclusive)[0]
        reason = "the version cannot be compared" if inconclusive and not hits[UNKNOWN] else "status unknown"
        return Outcome(UNKNOWN, False, {"interval": interval, "note": reason})
    # The version is in no interval that was understood.
    default = statement.default_status
    fixes_only = bool(statement.ranges) and all(i.get("status") == "unaffected" for i in statement.ranges)
    if default is None and fixes_only:
        default = AFFECTED  # Mozilla's records (see above)
    if default == AFFECTED:
        if _beyond_all(installed, statement.ranges):
            return Outcome(NOT_AFFECTED, clean, {"note": "newer than every version the record lists"})
        if (fix := _fixed_in_line(installed, statement.ranges)) is not None:
            return Outcome(NOT_AFFECTED, clean, {"note": f"at or past the fix of its version line, {fix}"})
        if fixes_only and statement.default_status is None:
            note = "the record lists only the versions that fix it"
        elif statement.ranges:
            note = "not in a listed range; the record's default is affected"
        else:
            note = "every version"
        fixed = _next_fix(installed, statement.ranges)
        return Outcome(AFFECTED, clean, {"note": note, **({"fixed": fixed} if fixed else {})})
    if not clean:
        return Outcome(UNKNOWN, False, {"note": statement.note or "some versions were not understood"})
    return Outcome(NOT_AFFECTED, True, {})


def _stream_ok(installed: str, stream: str) -> bool:
    """Whether an RPM version belongs to a version stream: ``0:5.15.0-309.el9uek`` to ``5.15.0``."""
    version = installed.split(":", 1)[-1].rpartition("-")[0] or installed.split(":", 1)[-1]
    return version.startswith(stream)


def _earliest(intervals: list[dict[str, str]]) -> dict[str, str]:
    def order(a: dict[str, str], b: dict[str, str]) -> int:
        return compare(a["fixed"], b["fixed"], a.get("scheme", "generic")) or 0

    return min(intervals, key=cmp_to_key(order))


def evaluate_distro(installed: str, statement: Statement) -> Outcome:
    """The verdict of a distro advisory for ``installed`` (alternative builds of one fix)."""
    candidates = [i for i in statement.ranges if not i.get("stream") or _stream_ok(installed, i["stream"])]
    if not candidates:
        return Outcome(NOT_AFFECTED, True, {"note": "the fix is for another version stream"})
    fixed = [i for i in candidates if i.get("fixed")]
    if not fixed:
        status = candidates[0].get("status", UNKNOWN)
        verdict = AFFECTED if status == AFFECTED else UNKNOWN
        note = candidates[0].get("note") or statement.note or "no fix yet"
        return Outcome(verdict, True, {**_about(candidates[0]), "fixed": None, "note": note})
    tag = dist_tag(installed)
    same_build = [i for i in fixed if tag is not None and dist_tag(i["fixed"]) == tag]
    chosen = _earliest(same_build or fixed)
    order = compare(installed, chosen["fixed"], chosen.get("scheme", "generic"))
    detail = {**_about(chosen), "fixed": chosen["fixed"]}
    if order is None:
        return Outcome(UNKNOWN, False, {**detail, "note": "the version cannot be compared"})
    return Outcome(AFFECTED if order < 0 else NOT_AFFECTED, True, detail)


def _about(interval: dict[str, str]) -> dict[str, str]:
    """The advisory and rating a distro interval carries (merged from several advisories)."""
    return {name: interval[name] for name in ("advisory", "severity") if interval.get(name)}


def evaluate(installed: str, statement: Statement) -> Outcome:
    return evaluate_distro(installed, statement) if statement.distro else evaluate_cve(installed, statement)


def combine(outcomes: Iterable[Outcome]) -> str:
    """The verdict of all statements on one vulnerability together."""
    seen = list(outcomes)
    if any(o.verdict == AFFECTED for o in seen):
        return AFFECTED
    if any(o.verdict == NOT_AFFECTED and o.clean for o in seen):
        return NOT_AFFECTED
    if any(o.verdict == UNKNOWN for o in seen):
        return UNKNOWN
    return NOT_AFFECTED

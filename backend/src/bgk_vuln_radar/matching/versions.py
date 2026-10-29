"""Version comparison by the rules of each version scheme.

- ``deb``: dpkg's order (Debian Policy 5.6.12): epoch, upstream version and
  revision; ``~`` sorts before everything, even the end of the version.
- ``rpm``: rpm's ``rpmvercmp`` on epoch, version and release; ``~`` sorts
  before, ``^`` after the end of the version.
- everything else (semver, pypi, maven, generic, ...): a tolerant natural order
  of numbers and words, enough for the ranges CNAs write. Words that mark a
  pre-release ("rc1", "beta") sort before the release; other words are patch
  levels and sort after it ("1.1.1w", "8.9p1", "22.2R3-S2"). A year in front
  meets a two-digit one as such: Adobe's older records write "2017.009.20058"
  for what Reader calls 17.009.20058, today's being 26.001.21563.

:func:`compare` returns -1, 0 or 1, or None when the two cannot be ordered: a
git commit, a malformed version, or an installed version less precise than the
bound ("10.0.26100" against "10.0.26100.4349": a Windows build without its
revision).
"""

from __future__ import annotations

import re

_DEB_CHARS = re.compile(r"^[A-Za-z0-9.+~:\-]+$")
_RPM_CHARS = re.compile(r"^[A-Za-z0-9._+~^:\-]+$")
_GENERIC_TOKEN = re.compile(r"\d+|[A-Za-z]+")
#: Words that mark a pre-release, ranked; single letters only count when a number follows ("1.0a1").
_PRE_RELEASE = {"dev": 0, "snapshot": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "m": 3, "milestone": 3}
_PRE_RELEASE |= {"pre": 4, "preview": 4, "ea": 4, "c": 5, "cr": 5, "rc": 5}
_LETTERS_NEED_NUMBER = frozenset({"a", "b", "c", "m"})
#: An installed version without the last parts of a bound this long is too imprecise to compare.
_PRECISE_PARTS = 4
#: Years a version may start with ("2017.009.20058").
_YEARS = (1990, 2099)


def _sign(value: int) -> int:
    return (value > 0) - (value < 0)


# --- dpkg ---


def _deb_order(char: str) -> int:
    if not char:
        return 0
    if char.isdigit():
        return 0
    if char.isalpha():
        return ord(char)
    if char == "~":
        return -1
    return ord(char) + 256


def _verrevcmp(a: str, b: str) -> int:
    """dpkg's ``verrevcmp``: non-digit runs character by character, digit runs as numbers."""
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _deb_order(a[i] if i < len(a) else "")
            bc = _deb_order(b[j] if j < len(b) else "")
            if ac != bc:
                return _sign(ac - bc)
            i += 1
            j += 1
        start_i = i
        while i < len(a) and a[i].isdigit():
            i += 1
        start_j = j
        while j < len(b) and b[j].isdigit():
            j += 1
        number_a, number_b = int(a[start_i:i] or 0), int(b[start_j:j] or 0)
        if number_a != number_b:
            return _sign(number_a - number_b)
    return 0


def _split_deb(version: str) -> tuple[int, str, str]:
    text = version.strip()
    if not _DEB_CHARS.match(text):
        raise ValueError(f"not a Debian version: {version!r}")
    epoch = 0
    if ":" in text:
        head, _, text = text.partition(":")
        if not head.isdigit():
            raise ValueError(f"bad epoch in {version!r}")
        epoch = int(head)
    upstream, dash, revision = text.rpartition("-")
    if not dash:
        upstream, revision = text, ""
    if not upstream:
        raise ValueError(f"no upstream version in {version!r}")
    return epoch, upstream, revision


def compare_deb(a: str, b: str) -> int:
    """dpkg's order of two versions; raises ValueError for a malformed one."""
    epoch_a, upstream_a, revision_a = _split_deb(a)
    epoch_b, upstream_b, revision_b = _split_deb(b)
    if epoch_a != epoch_b:
        return _sign(epoch_a - epoch_b)
    return _verrevcmp(upstream_a, upstream_b) or _verrevcmp(revision_a, revision_b)


# --- rpm ---


def _rpm_segment(text: str, start: int, digits: bool) -> int:
    end = start
    while end < len(text) and (text[end].isdigit() if digits else text[end].isalpha()):
        end += 1
    return end


def _rpmvercmp(a: str, b: str) -> int:
    """rpm's ``rpmvercmp``: alphanumeric segments; numbers beat letters; ``~`` before, ``^`` after the end."""
    if a == b:
        return 0
    i = j = 0
    while i < len(a) or j < len(b):
        while i < len(a) and not a[i].isalnum() and a[i] not in "~^":
            i += 1
        while j < len(b) and not b[j].isalnum() and b[j] not in "~^":
            j += 1
        ca, cb = a[i] if i < len(a) else "", b[j] if j < len(b) else ""
        if "~" in (ca, cb):
            if ca != "~":
                return 1
            if cb != "~":
                return -1
            i, j = i + 1, j + 1
            continue
        if "^" in (ca, cb):
            if not ca:
                return -1
            if not cb:
                return 1
            if ca != "^":
                return 1
            if cb != "^":
                return -1
            i, j = i + 1, j + 1
            continue
        if not (ca and cb):
            break
        digits = ca.isdigit()
        end_i, end_j = _rpm_segment(a, i, digits), _rpm_segment(b, j, digits)
        segment_a, segment_b = a[i:end_i], b[j:end_j]
        if not segment_b:
            return 1 if digits else -1
        if digits:
            segment_a, segment_b = segment_a.lstrip("0"), segment_b.lstrip("0")
            if len(segment_a) != len(segment_b):
                return 1 if len(segment_a) > len(segment_b) else -1
        if segment_a != segment_b:
            return 1 if segment_a > segment_b else -1
        i, j = end_i, end_j
    if i >= len(a) and j >= len(b):
        return 0
    return -1 if i >= len(a) else 1


def _split_evr(version: str) -> tuple[int, str, str]:
    text = version.strip()
    if not _RPM_CHARS.match(text):
        raise ValueError(f"not an RPM version: {version!r}")
    epoch = 0
    head, colon, rest = text.partition(":")
    if colon:
        if not head.isdigit():
            raise ValueError(f"bad epoch in {version!r}")
        epoch, text = int(head), rest
    number, dash, release = text.rpartition("-")
    if not dash:
        number, release = text, ""
    if not number:
        raise ValueError(f"no version in {version!r}")
    return epoch, number, release


def compare_rpm(a: str, b: str) -> int:
    """rpm's order of two ``[epoch:]version[-release]``; a missing epoch is 0, a missing release matches any."""
    epoch_a, number_a, release_a = _split_evr(a)
    epoch_b, number_b, release_b = _split_evr(b)
    if epoch_a != epoch_b:
        return _sign(epoch_a - epoch_b)
    order = _rpmvercmp(number_a, number_b)
    if order or not (release_a and release_b):
        return order
    return _rpmvercmp(release_a, release_b)


# --- everything else ---


def _generic_tokens(version: str) -> list[tuple[int, int | str, int]]:
    """``(kind, value, rank)``: kind 0 pre-release word, 1 other word, 2 number."""
    text = version.strip()
    if text[:1] in ("v", "V") and text[1:2].isdigit():
        text = text[1:]
    raw = list(_GENERIC_TOKEN.finditer(text))
    tokens: list[tuple[int, int | str, int]] = []
    for index, match in enumerate(raw):
        token = match.group()
        if token.isdigit():
            tokens.append((2, int(token), 0))
            continue
        word = token.lower()
        followed_by_number = index + 1 < len(raw) and raw[index + 1].group().isdigit()
        if word in _PRE_RELEASE and (word not in _LETTERS_NEED_NUMBER or followed_by_number):
            tokens.append((0, word, _PRE_RELEASE[word]))
        else:
            tokens.append((1, word, 0))
    return tokens


def _token_order(a: tuple[int, int | str, int], b: tuple[int, int | str, int]) -> int:
    if a[0] != b[0]:
        return _sign(a[0] - b[0])
    if a[0] == 2:
        return _sign(int(a[1]) - int(b[1]))
    if a[0] == 0 and a[2] != b[2]:
        return _sign(a[2] - b[2])
    return (a[1] > b[1]) - (a[1] < b[1])  # type: ignore[operator]  # both words


def _two_digit_years(a: list[tuple[int, int | str, int]], b: list[tuple[int, int | str, int]]) -> None:
    """``2017.009`` against ``26.001``: the year counts as 17 (in place)."""
    if not a or not b or a[0][0] != 2 or b[0][0] != 2:
        return
    first_a, first_b = int(a[0][1]), int(b[0][1])
    if _YEARS[0] <= first_a <= _YEARS[1] and first_b < 100:
        a[0] = (2, first_a % 100, 0)
    elif _YEARS[0] <= first_b <= _YEARS[1] and first_a < 100:
        b[0] = (2, first_b % 100, 0)


def compare_generic(installed: str, bound: str) -> int | None:
    """A natural order for versions of no particular scheme; None if they cannot be ordered."""
    a, b = _generic_tokens(installed), _generic_tokens(bound)
    if not any(kind == 2 for kind, _, _ in a) or not any(kind == 2 for kind, _, _ in b):
        return None
    _two_digit_years(a, b)
    for token_a, token_b in zip(a, b, strict=False):
        order = _token_order(token_a, token_b)
        if order:
            return order
    if len(a) == len(b):
        return 0
    longer, sign = (a, 1) if len(a) > len(b) else (b, -1)
    rest = longer[min(len(a), len(b)) :]
    if all(kind == 2 and value == 0 for kind, value, _ in rest):
        return 0  # "1.0.0" is "1.0"
    if rest[0][0] == 0:
        return -sign  # the longer one is a pre-release of the shorter: "1.0-rc1" < "1.0"
    if sign < 0 and rest[0][0] == 2 and sum(1 for kind, _, _ in b if kind == 2) >= _PRECISE_PARTS:
        return None  # the installed version lacks the last numbers of a long bound
    return sign


def compare(installed: str, bound: str, scheme: str) -> int | None:
    """The order of ``installed`` relative to ``bound`` under ``scheme``; None if it cannot be told."""
    try:
        if scheme == "deb":
            return compare_deb(installed, bound)
        if scheme == "rpm":
            return compare_rpm(installed, bound)
    except ValueError:
        return None
    if scheme == "git":
        return None
    return compare_generic(installed, bound)

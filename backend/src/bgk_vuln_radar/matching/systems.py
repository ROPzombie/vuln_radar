"""Which operating systems a statement is about, and whether that rules out a software entry's.

A CVE record may limit a product to systems: CVE 5 ``platforms`` ("Windows",
"macOS", "x64-based Systems"), a CPE's target software
(``cpe:2.3:a:microsoft:office_365:*:*:*:*:*:macos:*:*`` is Microsoft's Office
for Mac) and the operating systems a CPE configuration runs a product on
(NVD's "Firefox and Windows"). A statement that names systems, none of them
the software's, does not apply to it: Office for Mac's builds (16.114...) would
make every Office on Windows (16.0...) look old. Statements that name no system
("x64-based Systems") apply everywhere, and so do all of them to software whose
system is not known. A statement for Unix (Solaris, HP-UX, AIX, or "Unix")
applies to Linux and macOS too, never to Windows.
"""

from __future__ import annotations

import re
from functools import lru_cache

#: OS families, and how statements and platforms name them.
_FAMILIES = (
    ("windows", re.compile(r"\bwindows\b|\bwin(?:32|64)\b")),
    ("macos", re.compile(r"\bmac ?os\b|\bos ?x\b|\bmac\b")),
    # Apple's, not Cisco's ("Cisco IOS XE").
    ("ios", re.compile(r"(?<!cisco )\bi(?:phone ?)?os\b(?! x[er]\b)|\bipad ?os\b|\biphone\b|\bipad\b")),
    ("android", re.compile(r"\bandroid\b")),
    ("linux", re.compile(r"\blinux\b|\bubuntu\b|\bdebian\b|\bred hat\b|\bsuse\b|\bcentos\b|\balmalinux\b|\brocky\b")),
    ("chromeos", re.compile(r"\bchrome ?os\b")),
    ("unix", re.compile(r"\bunix\b|\bsolaris\b|\bsunos\b|\bhp-ux\b|\baix\b|\b(?:free|open|net)bsd\b")),
)
#: The families a statement for Unix applies to.
_UNIX_LIKE = frozenset({"unix", "linux", "macos"})


@lru_cache(maxsize=4096)
def families(*names: str) -> frozenset[str]:
    """The OS families named: ``("macos",)`` → {macos}; ``("x64-based Systems",)`` → none."""
    found: set[str] = set()
    for name in names:
        text = name.casefold().replace("_", " ")
        found.update(family for family, pattern in _FAMILIES if pattern.search(text))
    return frozenset(found)


def family_of(platform: str) -> str | None:
    """The OS family of a software entry's platform ("Microsoft Windows Server 2022"), None if not clear."""
    found = families(platform) if platform else frozenset()
    return next(iter(found)) if len(found) == 1 else None


def applies(systems: frozenset[str], family: str | None) -> bool:
    """Whether a statement about ``systems`` applies to software on ``family``."""
    return not systems or family is None or family in systems or ("unix" in systems and family in _UNIX_LIKE)

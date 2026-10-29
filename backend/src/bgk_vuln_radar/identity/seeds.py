"""The radar's alias list: software that the CVE records name differently than the inventory.

Keys are canonical names (``identity/normalize.py``) as Rapid7 reports the
software, matched with and without the version that ends the name; values are
the lookup keys of the products, as the vulnerability data has them
(``vp:<vendor>:<product>``, ``cpe:<vendor>:<product>``). Only what the
canonical names cannot bring together belongs here, each checked against the
full CVE list (2026-10-26). :data:`PATTERNS` covers names with a version
inside, and names that are parts of other software. A site's own rules come
first.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Alias:
    keys: tuple[str, ...]
    #: Compare the version in the name, not the installed one: Python's installer reports
    #: "Python 3.14.3" as 3.14.3150.0, which would lie beyond every fix of 3.14.
    version_from_name: bool = False


#: The interpreter, which the records name CPython.
CPYTHON = (
    "vp:python software foundation:cpython",
    "vp:python:cpython",
    "cpe:python:cpython",
    "cpe:python_software_foundation:cpython",
    "vp:python:python",
    "cpe:python:python",
)

ALIASES: dict[tuple[str, str], Alias] = {
    # "Python 3.14.3 (64-bit)", "Python 2.7.12".
    ("python", "python"): Alias(CPYTHON, version_from_name=True),
    # Office on Windows from Microsoft 365 ("Office 365", 16.0.x): Microsoft 365 Apps. Microsoft's
    # CPE office_365 is Office for Mac (16.1xx builds), which the name alone would find.
    ("microsoft", "office 365"): Alias(
        ("cpe:microsoft:365_apps", "vp:microsoft:microsoft 365 apps for enterprise"),
    ),
    # MSXML 6, a part of Windows; Microsoft's records call it XML Core Services.
    ("microsoft", "msxml"): Alias(("vp:microsoft:xml core services",)),
    # Edge, Chromium's (2026-10-27): Microsoft's records call it "Microsoft Edge (Chromium-based)", NVD
    # edge_chromium, CISA's additions "edge" or "edge chromium". NVD's plain edge is EdgeHTML, the
    # browser of Windows 10 until 2021, whose CVEs name no versions to compare with today's.
    ("microsoft", "edge"): Alias(
        (
            "vp:microsoft:microsoft edge (chromium-based)",
            "cpe:microsoft:edge_chromium",
            "vp:microsoft:edge chromium",
            "vp:microsoft:edge",
        ),
    ),
}


@dataclass(frozen=True, slots=True)
class Pattern:
    """Names of one vendor matching ``product`` (the canonical product): an alias, or, without one,
    a part of other software that needs no matching of its own."""

    vendor: str
    product: re.Pattern[str]
    alias: Alias | None = None


#: The parts Python's Windows installer (3.5 on) lists besides the interpreter.
_PYTHON_PARTS = (
    "add to path|development libraries|documentation|executables|pip bootstrap|standard library|"
    "tcl/tk support|test suite|utility scripts|debug symbols|debug binaries|freethreaded binaries"
)

PATTERNS: tuple[Pattern, ...] = (
    # "Python 3.11.0 Core Interpreter (64-bit)": the interpreter, compared as 3.11.0. Often the
    # only entry of an installation: the bundle entry "Python 3.11.0 (64-bit)" is missing.
    Pattern("python", re.compile(r"^python (?P<version>\d+\.\d+\.\d+) core interpreter$"), Alias(CPYTHON)),
    Pattern("python", re.compile(rf"^python \d+\.\d+\.\d+ (?:{_PYTHON_PARTS})$")),
    Pattern("python", re.compile(r"^launcher$")),  # py.exe, which comes with the interpreter
)

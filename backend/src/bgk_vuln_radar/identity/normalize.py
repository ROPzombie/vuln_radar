"""Software names as the radar compares them, Rapid7's and the CVE records' alike.

Rapid7 reports what Windows' uninstall entries and its fingerprints say ("Adobe
Acrobat Reader - Deutsch", "Intel(R) Management Engine Components", "Python
2.7.12"); CVE records name products their CNA's way ("Acrobat Reader",
"Microsoft .NET Framework 4.8.1"). Both are brought into one canonical form, so
that equal products meet without a rule:

- **vendor:** ®/™, legal forms and generic words at the end dropped, case folded
  ("Intel Corporation" → "intel", "Apache Software Foundation" → "apache").
- **product:** case folded; ®/™, bitness and architecture ("x64", "64-bit"),
  language tags ("- Deutsch", "(x64 de)", "(en-US)"), a build number in
  parentheses and the vendor's name at the start dropped; the vendor's name only
  if a word follows it ("Google Chrome" → "chrome"; "Python 2.7.12" and "Python
  3.11.0 Core Interpreter" by Python stay).
- **base:** the product without a version at its end ("python 2.7.12" →
  "python"). It is tried only when the full name names no product: in
  Microsoft's records ".NET Framework 4.8.1" is a product of its own.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from bgk_vuln_radar.normalize.keys import PLACEHOLDER_VENDORS, normalize_name

#: Words at the end of a vendor name that tell nothing apart ("Check Point Software Technologies").
_VENDOR_TAIL = re.compile(
    r"\s+(?:software foundation|foundation|software|technologies|technology|systems|solutions|"
    r"semiconductor|industries|international|networks|communications|group|labs|project|team|"
    r"development|computer|electronics|holdings|services|enterprises)$"
)
_ARCHITECTURES = "x64|x86|x86_64|x86-64|amd64|arm64|aarch64|ia64|win64|win32|64-bit|32-bit|64bit|32bit"
_ARCHITECTURE = re.compile(rf"\b(?:{_ARCHITECTURES}|64 bit|32 bit)\b")
_LANGUAGES = (
    "deutsch|german|englisch|english|français|francais|french|italiano|italian|español|espanol|"
    "spanish|nederlands|dutch|polski|polish|multilingual|mui"
)
#: Two-letter language codes, counted only inside brackets of noise: "(x64 de)".
_CODES = "de|en|fr|it|es|nl|pl|pt|ru|ja|zh|ko|sv|da|fi|no|nb|cs|hu|tr|el|ro|uk|ar|he"
#: A bracket that holds nothing but bitness, architecture and language: "(64-bit x64)", "(x64 de)".
_NOISE_BRACKET = re.compile(
    rf"\(\s*(?:(?:{_ARCHITECTURES}|{_LANGUAGES}|{_CODES}|[a-z]{{2}}-[a-z]{{2}}|64 bit|32 bit)[\s,]*)+\)"
)
#: "- Deutsch" or "English" at the end, and locale tags like "en-us" anywhere.
_LANGUAGE_TAIL = re.compile(rf"(?:\s+-\s+|\s+)(?:{_LANGUAGES})$")
_LOCALE = re.compile(r"\b[a-z]{2}-[a-z]{2}\b")
_LETTER = re.compile(r"[a-z]")
#: A build number in parentheses at the end: "zoom workplace (47909)".
_BUILD = re.compile(r"\s*\(\s*\d[\d.]*\s*\)$")
#: A version at the end: "2.7.12", "v10.0", "24h2" is not one (letters inside).
_TRAILING_VERSION = re.compile(r"\s+v?(\d+(?:\.\d+)*[a-z]?)$")
_SPACES = re.compile(r"\s+")
_EDGES = re.compile(r"^[\s.,;:\-_/]+|[\s.,;:\-_/]+$")


@dataclass(frozen=True, slots=True)
class Name:
    """A product's canonical name."""

    vendor: str
    product: str
    #: The product without a version at its end; the product itself if it has none.
    base: str
    #: The version that ended the product's name ("2.7.12"), if any.
    version_hint: str = ""


def canonical_vendor(vendor: str) -> str:
    """``Intel(R) Corporation`` → ``intel``; placeholders (``n/a``) → empty."""
    if not isinstance(vendor, str) or vendor.strip().casefold() in PLACEHOLDER_VENDORS:
        return ""
    text = normalize_name(vendor, vendor=True)
    previous = None
    while previous != text:  # "Check Point Software Technologies": two generic words
        previous = text
        text = _VENDOR_TAIL.sub("", text).strip()
    return _clean(text)


def canonical(vendor: str, product: str) -> Name:
    """The canonical name of a vendor's product."""
    vendor_c = canonical_vendor(vendor)
    text = _NOISE_BRACKET.sub(" ", normalize_name(product))
    text = _clean(_LOCALE.sub(" ", _ARCHITECTURE.sub(" ", text)))
    previous = None
    while previous != text:
        previous = text
        text = _clean(_LANGUAGE_TAIL.sub("", text))
        text = _clean(_BUILD.sub("", text))
    # "Google Chrome" by Google is "chrome"; "7-Zip" by 7-Zip and "Python 2.7.12" by Python stay.
    for prefix in _prefixes(vendor, vendor_c):
        rest = text[len(prefix) + 1 :]
        if text.startswith(prefix + " ") and _LETTER.match(_EDGES.sub("", rest)):  # ".NET" counts as a word
            text = _clean(rest)  # "microsoft .net framework" → "net framework", as without the vendor
            break
    base, hint = text, ""
    if (found := _TRAILING_VERSION.search(text)) and found.start() > 0:
        base, hint = _clean(text[: found.start()]), found.group(1)
    return Name(vendor_c, text, base or text, hint)


def _prefixes(vendor: str, vendor_c: str) -> list[str]:
    """Ways a product name may start with its vendor's: the canonical name, the name before
    generic words, and its first word ("intel" of "Intel Corporation")."""
    plain = normalize_name(vendor, vendor=True) if isinstance(vendor, str) else ""
    words = vendor_c.split()
    candidates = [plain, vendor_c, words[0] if words else ""]
    return sorted({c for c in candidates if len(c) >= 2}, key=len, reverse=True)


def _clean(text: str) -> str:
    text = text.replace("()", " ")
    return _EDGES.sub("", _SPACES.sub(" ", text)).strip()

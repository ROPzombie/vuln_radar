"""Lookup keys for products: normalised vendor and product, and package URLs.

A key says *which product* a statement is about; the matcher looks software up
by it. The normaliser here is deliberately simple (case, symbols, legal forms);
identity resolution (phase 1, step 3) adds alias rules on top. Keys are derived
data: ``bgk-vuln-radar normalize`` recomputes them after a change.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

#: Vendor names that name no vendor (WPScan, for one, writes "Unknown").
PLACEHOLDER_VENDORS = frozenset({"", "unknown", "n/a", "na", "none", "unspecified", "-", "*"})

_SYMBOLS = re.compile(r"[®™©]|\((?:r|tm|c)\)", re.IGNORECASE)
_LEGAL_FORM = re.compile(
    r"[\s,]+(?:inc|incorporated|corp|corporation|co|company|ltd|limited|llc|l\.l\.c|gmbh|ag|s\.?a|"
    r"b\.?v|n\.?v|plc|oy|ab|as|a/s|s\.?r\.?l|s\.?p\.?a|kg|se|pty|llp|lp)\.?$",
    re.IGNORECASE,
)
_SEPARATORS = re.compile(r"[\s_]+")
_EDGE_PUNCTUATION = re.compile(r"^[\s.,;:\-]+|[\s.,;:\-]+$")

#: Package registries in CVE records' ``collectionURL``, by host (and path), as purl types.
_REGISTRIES: tuple[tuple[str, str, str], ...] = (
    ("pypi.org", "", "pypi"),
    ("pypi.python.org", "", "pypi"),
    ("www.npmjs.com", "", "npm"),
    ("npmjs.com", "", "npm"),
    ("registry.npmjs.org", "", "npm"),
    ("repo.maven.apache.org", "/maven2", "maven"),
    ("repo1.maven.org", "/maven2", "maven"),
    ("central.sonatype.com", "", "maven"),
    ("pkg.go.dev", "", "golang"),
    ("proxy.golang.org", "", "golang"),
    ("crates.io", "", "cargo"),
    ("rubygems.org", "", "gem"),
    ("packagist.org", "", "composer"),
    ("www.nuget.org", "", "nuget"),
    ("nuget.org", "", "nuget"),
    ("hex.pm", "", "hex"),
    ("pub.dev", "", "pub"),
    ("github.com", "", "github"),
)


def normalize_name(value: object, *, vendor: bool = False) -> str:
    """Case-folded, without ®/™ and separators at the edges; vendors also lose a
    trailing legal form (never products: "Java SE" is not "Java").

    >>> normalize_name("Oracle Corporation", vendor=True)
    'oracle'
    >>> normalize_name("Intel(R) Corporation", vendor=True)
    'intel'
    >>> normalize_name("Oracle Java SE")
    'oracle java se'
    """
    if not isinstance(value, str):
        return ""
    text = _SYMBOLS.sub("", value).strip()
    previous = None
    while vendor and previous != text:  # "Foo Co., Ltd." has two legal forms
        previous = text
        text = _LEGAL_FORM.sub("", text).strip()
    text = _SEPARATORS.sub(" ", text.casefold())
    return _EDGE_PUNCTUATION.sub("", text)


def vp_key(vendor: object, product: object) -> str | None:
    """``vendor:product``, normalised; the vendor part is empty if the vendor is a placeholder."""
    name = normalize_name(product)
    if not name:
        return None
    vendor_name = "" if not isinstance(vendor, str) or vendor.strip().lower() in PLACEHOLDER_VENDORS else vendor
    return f"{normalize_name(vendor_name, vendor=True)}:{name}"


def purl_type_for(collection_url: object) -> str | None:
    """The purl type of a package registry URL, or None for an unknown registry."""
    if not isinstance(collection_url, str):
        return None
    parts = urlsplit(collection_url.strip().lower())
    host, path = parts.hostname or "", parts.path.rstrip("/")
    for registry, prefix, purl_type in _REGISTRIES:
        if host == registry and path.startswith(prefix):
            return purl_type
    return None


def purl_key(collection_url: object, package_name: object) -> str | None:
    """``type/namespace/name`` of a package in a known registry, without version.

    Names follow each ecosystem's rules: PyPI and npm compare case-insensitively
    (PyPI also treats ``-``, ``_`` and ``.`` alike); Maven's ``group:artifact``
    becomes ``group/artifact``.
    """
    purl_type = purl_type_for(collection_url)
    if purl_type is None or not isinstance(package_name, str) or not package_name.strip():
        return None
    name = package_name.strip()
    if purl_type == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    elif purl_type in ("npm", "github", "nuget", "composer"):
        name = name.lower()
    elif purl_type == "maven":
        name = name.replace(":", "/")
    return f"{purl_type}/{name}"

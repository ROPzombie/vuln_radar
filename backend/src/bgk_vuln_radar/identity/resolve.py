"""Which product a software entry is (docs/PLAN.md, section 3, "Resolver order").

For software that is no distro package and not Windows itself, in this order:

1. the site's rules: for the name as it is, then for every version in the name. A rule
   maps to products by their lookup keys, or by a product name to watch for
   (``name:citrix:workspace environment management``): whatever the CVE records
   name so at each matching, nothing until a first record does;
2. the radar's alias list (``identity/seeds.py``), with its patterns for names
   that hold a version ("Python 3.11.0 Core Interpreter") and for parts of
   other software, which need no matching of their own ("... pip Bootstrap");
3. the products the vulnerability data names under the same canonical name;
4. the same without the version that ends the name ("Python 2.7.12" → "python").

Rules come first: the data may name an old product the same way ("Edge", the
EdgeHTML one) while the site's people know better. A name without a vendor is
never resolved by itself: "Google Docs Offline" (a browser extension) would
meet any vendor's product of that name. Before ``product_name`` is built, the
plain lookup key is all there is.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.identity.index import has_product_names
from bgk_vuln_radar.identity.normalize import Name, canonical
from bgk_vuln_radar.identity.seeds import ALIASES, PATTERNS, Pattern
from bgk_vuln_radar.matching.distros import distro_of, is_distro_package
from bgk_vuln_radar.matching.windows import is_windows
from bgk_vuln_radar.models import MappingRule, ProductName
from bgk_vuln_radar.normalize.keys import vp_key

Key = tuple[str, str]
_CHUNK = 2000
#: Raised with every change of how names are resolved: the next matching rebuilds ``product_name``
#: first, and counts the findings that only the change brings as baseline (newly identified software,
#: not news). 2: the vendor's name stays before a version (2026-10-26). 3: Edge is Chromium's (2026-10-27).
IDENTITY_VERSION = 3

#: How a software entry was identified, where the evidence of a finding says so.
VIA = ("rule", "alias", "base")
#: The key type of a product named by its canonical name in a rule (a product to watch for).
WATCH = "name"


@dataclass(frozen=True, slots=True)
class Resolution:
    name: Name
    #: (key type, key) to look the software up under; empty if no product is known.
    keys: tuple[Key, ...] = ()
    #: ``rule``, ``ignored`` (by a rule), ``alias``, ``excluded`` (a part of other software, by the
    #: radar's list), ``name``, ``base``, ``key`` (no product index yet), or empty: unresolved.
    via: str = ""
    #: The version to compare instead of the installed one, from the name ("3.14.3"), or empty.
    version: str = ""
    #: When the site's rule that decided it was made.
    decided_at: datetime | None = None


def identified_by_name(vendor: str, product: str, platform: str, *, is_os: bool) -> bool:
    """Whether a software entry is identified by vendor and product: not a distro package (its
    distribution's advisories decide), not Windows (its build line) and not Linux itself."""
    if is_os:
        return distro_of(platform) is None and vendor.strip().lower() != "linux" and not is_windows(vendor, product)
    return not is_distro_package(vendor, is_os=False)


def watch_key(vendor: str, product: str) -> str | None:
    """``name:citrix:workspace environment management``: a product to watch for, by its canonical name;
    None without a vendor or a product (a name alone says too little)."""
    name = canonical(vendor, product)
    if not name.vendor or not name.product:
        return None
    return f"{WATCH}:{name.vendor}:{name.product}"


def _watched(key: str) -> tuple[str, str]:
    """The canonical (vendor, product) of a watch key's key part."""
    vendor, _, product = key.partition(":")
    return vendor, product


def split_key(text: str) -> Key:
    """``vp:google:chrome`` → ``("vp", "google:chrome")``."""
    key_type, _, key = text.partition(":")
    return key_type, key


_PATTERNS: dict[str, list[Pattern]] = defaultdict(list)
for _pattern in PATTERNS:
    _PATTERNS[_pattern.vendor].append(_pattern)


@dataclass(frozen=True, slots=True)
class _Rule:
    action: str
    keys: tuple[Key, ...]
    created_at: datetime | None = None


class Resolver:
    """Resolves the software names of one site; :meth:`load` reads what that takes."""

    def __init__(
        self,
        names: dict[tuple[str, str], Name],
        rules: dict[tuple[str, str, bool], _Rule],
        products: dict[tuple[str, str], list[Key]],
        *,
        indexed: bool,
    ) -> None:
        self._names = names
        self._rules = rules
        self._products = products
        self._indexed = indexed

    @classmethod
    async def load(cls, db: AsyncSession, site_id: uuid.UUID, software: Iterable[tuple[str, str]]) -> Resolver:
        """For the site's (vendor, product) pairs."""
        names = {pair: canonical(*pair) for pair in set(software)}
        rules = {
            (rule.vendor, rule.product, rule.any_version): _Rule(
                rule.action, tuple(split_key(k) for k in rule.keys), rule.created_at
            )
            for rule in await db.scalars(select(MappingRule).where(MappingRule.site_id == site_id))
        }
        watched = {_watched(key) for rule in rules.values() for key_type, key in rule.keys if key_type == WATCH}
        wanted = sorted(
            {(n.vendor, n.product) for n in names.values() if n.vendor}
            | {(n.vendor, n.base) for n in names.values() if n.vendor}
            | watched
        )
        products: dict[tuple[str, str], list[Key]] = defaultdict(list)
        for start in range(0, len(wanted), _CHUNK):
            rows = await db.execute(
                select(ProductName.vendor, ProductName.product, ProductName.key_type, ProductName.key).where(
                    tuple_(ProductName.vendor, ProductName.product).in_(wanted[start : start + _CHUNK])
                )
            )
            for vendor, product, key_type, key in rows:
                products[(vendor, product)].append((key_type, key))
        return cls(names, rules, dict(products), indexed=await has_product_names(db))

    def resolve(self, vendor: str, product: str) -> Resolution:
        name = self._names.get((vendor, product)) or canonical(vendor, product)
        for wanted in ((name.vendor, name.product, False), (name.vendor, name.base, True)):
            if (rule := self._rules.get(wanted)) is not None:
                if rule.action == "ignore":
                    return Resolution(name, via="ignored", decided_at=rule.created_at)
                return Resolution(name, self._expand(rule.keys), "rule", decided_at=rule.created_at)
        if alias := ALIASES.get((name.vendor, name.product)) or ALIASES.get((name.vendor, name.base)):
            version = name.version_hint if alias.version_from_name else ""
            return Resolution(name, tuple(split_key(k) for k in alias.keys), "alias", version)
        for pattern in _PATTERNS.get(name.vendor, ()):
            if found_name := pattern.product.match(name.product):
                if pattern.alias is None:
                    return Resolution(name, via="excluded")
                keys = tuple(split_key(k) for k in pattern.alias.keys)
                return Resolution(name, keys, "alias", found_name.groupdict().get("version") or "")
        if not name.vendor:
            return Resolution(name)
        if found := self._products.get((name.vendor, name.product)):
            return Resolution(name, tuple(sorted(found)), "name")
        if name.base != name.product and (found := self._products.get((name.vendor, name.base))):
            return Resolution(name, tuple(sorted(found)), "base")
        if not self._indexed and (key := vp_key(vendor, product)):
            return Resolution(name, (("vp", key),), "key")
        return Resolution(name)

    def _expand(self, keys: tuple[Key, ...]) -> tuple[Key, ...]:
        """A rule's keys, its watched product names replaced by the products the data names so now."""
        found: set[Key] = set()
        for key_type, key in keys:
            if key_type == WATCH:
                found.update(self._products.get(_watched(key), []))
            else:
                found.add((key_type, key))
        return tuple(sorted(found))

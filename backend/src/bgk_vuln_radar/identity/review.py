"""A site's review queue (docs/PLAN.md, section 3, "Review queue"), refreshed after each matching.

- **Unmapped entries:** software names of the site that name no known product
  (no rule, alias or product of that name), most installations first. A person
  maps them, using the product search, or ignores them.
- **Rapid7 finds, radar doesn't:** CVEs InsightVM finds on the site's machines
  that the radar has no finding for, while no software of the site maps to any
  product the CVE names; grouped by product. Left out: CVEs with distro
  advisories (the packages' own advisories decide) and Windows itself (its CVEs
  count for 60 days).

The queue suggests nothing: fuzzy suggestions turned out mostly wrong on BGK's
software (2026-10-26) and cost more trust than they saved time.
"""

from __future__ import annotations

import time
import uuid
from collections import defaultdict
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass, field

import structlog
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.bulk import copy_rows, table_of
from bgk_vuln_radar.identity.index import NAMED_KEYS
from bgk_vuln_radar.identity.normalize import canonical
from bgk_vuln_radar.identity.resolve import Resolver, identified_by_name
from bgk_vuln_radar.inventory.noise import filtered
from bgk_vuln_radar.matching.windows import is_windows
from bgk_vuln_radar.models import (
    Finding,
    IdentityGap,
    IdentityReview,
    KernelAffected,
    ProductName,
    Rapid7Detection,
    Rapid7DetectionTeam,
    Site,
    Software,
    SoftwareTeam,
    VulnAffected,
)
from bgk_vuln_radar.models.base import utcnow

log = structlog.get_logger(__name__)

MAX_EXAMPLES = 5
_CHUNK = 5000


@dataclass(slots=True)
class _Unmapped:
    shown_vendor: str
    shown_product: str
    entries: int = 0
    installations: int = 0
    teams: set[uuid.UUID] = field(default_factory=set)


@dataclass(slots=True)
class _Gap:
    shown_vendor: str
    shown_product: str
    keys: set[str] = field(default_factory=set)
    cves: set[str] = field(default_factory=set)
    machines: int = 0
    teams: set[uuid.UUID] = field(default_factory=set)


def _chunks[T](items: Sequence[T]) -> Iterable[Sequence[T]]:
    for start in range(0, len(items), _CHUNK):
        yield items[start : start + _CHUNK]


async def _detections(db: AsyncSession, site_id: uuid.UUID) -> dict[str, tuple[int, set[uuid.UUID]]]:
    """CVEs InsightVM finds on the site's machines: machines and the teams owning them."""
    found = {
        cve: (machines, set[uuid.UUID]())
        for cve, machines in await db.execute(
            select(Rapid7Detection.cve_id, Rapid7Detection.machines).where(Rapid7Detection.site_id == site_id)
        )
    }
    teams = await db.execute(
        select(Rapid7DetectionTeam.cve_id, Rapid7DetectionTeam.team_id).where(Rapid7DetectionTeam.site_id == site_id)
    )
    for cve, team in teams:
        if cve in found:
            found[cve][1].add(team)
    return found


async def _cve_products(
    db: AsyncSession, cves: Sequence[str]
) -> tuple[dict[str, list[tuple[str, str, str]]], set[str]]:
    """Per CVE its named products (``vp:google:chrome``, vendor, product); and the CVEs with distro advisories."""
    products: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    distro: set[str] = set()
    for chunk in _chunks(cves):
        rows = await db.execute(
            select(
                VulnAffected.vuln_id, VulnAffected.key_type, VulnAffected.key, VulnAffected.vendor, VulnAffected.product
            )
            .where(VulnAffected.vuln_id.in_(chunk), VulnAffected.key_type.in_((*NAMED_KEYS, "distro")))
            .distinct()
        )
        for cve, key_type, key, vendor, product in rows:
            if key_type == "distro":
                distro.add(cve)
            else:
                products[cve].append((f"{key_type}:{key}", vendor or "", product or ""))
        distro.update(
            await db.scalars(select(KernelAffected.vuln_id).where(KernelAffected.vuln_id.in_(chunk)).distinct())
        )
    return products, distro


async def refresh_review(sessionmaker: async_sessionmaker[AsyncSession], site_id: uuid.UUID) -> tuple[int, int]:
    """Rebuild the site's review queue; returns the numbers of unmapped names and of gaps."""
    started = time.monotonic()
    async with sessionmaker() as db:
        site = await db.get(Site, site_id)
        if site is None:
            return 0, 0
        software = [
            row
            for row in await db.execute(
                select(
                    Software.id,
                    Software.vendor,
                    Software.product,
                    Software.platform,
                    Software.is_os,
                    Software.installations,
                    Software.type,
                    Software.family,
                ).where(Software.site_id == site_id)
            )
            if identified_by_name(row.vendor, row.product, row.platform, is_os=row.is_os)
            and not filtered(row.type, row.family, site.noise_filter)  # left out by the site's noise filter
        ]
        owners: dict[uuid.UUID, set[uuid.UUID]] = defaultdict(set)
        for software_id, team_id in await db.execute(
            select(SoftwareTeam.software_id, SoftwareTeam.team_id)
            .join(Software, Software.id == SoftwareTeam.software_id)
            .where(Software.site_id == site_id)
        ):
            owners[software_id].add(team_id)
        resolver = await Resolver.load(db, site_id, [(row.vendor, row.product) for row in software])
        mapped: set[str] = set()
        unmapped: dict[tuple[str, str], _Unmapped] = {}
        for row in software:
            resolution = resolver.resolve(row.vendor, row.product)
            name = resolution.name
            mapped.update(f"{key_type}:{key}" for key_type, key in resolution.keys)
            if resolution.via:
                continue  # resolved, ignored by a rule, or a part of other software
            item = unmapped.setdefault((name.vendor, name.product), _Unmapped(row.vendor, row.product))
            item.entries += 1
            item.installations += row.installations
            item.teams |= owners.get(row.id, set())

        detections = await _detections(db, site_id)
        with_finding = set(await db.scalars(select(Finding.vuln_id).where(Finding.site_id == site_id).distinct()))
        products, distro = await _cve_products(db, sorted(detections))
        canonical_of = await _canonical_names(db, {key for cve in detections for key, _, _ in products.get(cve, [])})

        gaps: dict[tuple[str, str], _Gap] = {}
        for cve, (machines, teams) in detections.items():
            named = products.get(cve, [])
            if cve in with_finding or cve in distro or not named or any(key in mapped for key, _, _ in named):
                continue
            for key, vendor, product in named:
                if is_windows(vendor, product):
                    continue
                ident = canonical_of.get(key) or _canonical_pair(vendor, product)
                gap = gaps.setdefault(ident, _Gap(vendor, product))
                gap.keys.add(key)
                gap.cves.add(cve)
                gap.machines = max(gap.machines, machines)
                gap.teams |= teams

        now = utcnow()
        review_rows = [
            {
                "site_id": site_id,
                "vendor": vendor[:300],
                "product": product[:300],
                "shown_vendor": item.shown_vendor,
                "shown_product": item.shown_product,
                "entries": item.entries,
                "installations": item.installations,
                "teams": sorted(item.teams),
                "updated_at": now,
            }
            for (vendor, product), item in unmapped.items()
        ]
        gap_rows = [
            {
                "site_id": site_id,
                "vendor": vendor[:300],
                "product": product[:300],
                "shown_vendor": gap.shown_vendor,
                "shown_product": gap.shown_product,
                "keys": sorted(gap.keys)[:50],
                "cves": len(gap.cves),
                "machines": gap.machines,
                "examples": sorted(gap.cves, reverse=True)[:MAX_EXAMPLES],
                "teams": sorted(gap.teams),
                "updated_at": now,
            }
            for (vendor, product), gap in gaps.items()
        ]
        await db.execute(delete(IdentityReview).where(IdentityReview.site_id == site_id))
        await db.execute(delete(IdentityGap).where(IdentityGap.site_id == site_id))
        await copy_rows(db, table_of(IdentityReview), review_rows)
        await copy_rows(db, table_of(IdentityGap), gap_rows)
        await db.commit()
    log.info(
        "identity.review",
        site_id=str(site_id),
        unmapped=len(review_rows),
        gaps=len(gap_rows),
        took_ms=int((time.monotonic() - started) * 1000),
    )
    return len(review_rows), len(gap_rows)


def _canonical_pair(vendor: str, product: str) -> tuple[str, str]:
    name = canonical(vendor, product)
    return name.vendor, name.product


async def _canonical_names(db: AsyncSession, keys: Collection[str]) -> dict[str, tuple[str, str]]:
    """The canonical (vendor, product) of lookup keys, as ``product_name`` has them."""
    found: dict[str, tuple[str, str]] = {}
    pairs = sorted(tuple(key.split(":", 1)) for key in keys)
    for chunk in _chunks(pairs):
        for key_type in {key_type for key_type, _ in chunk}:
            rows = await db.execute(
                select(ProductName.key, ProductName.vendor, ProductName.product).where(
                    ProductName.key_type == key_type,
                    ProductName.key.in_([key for kind, key in chunk if kind == key_type]),
                )
            )
            found.update({f"{key_type}:{key}": (vendor, product) for key, vendor, product in rows})
    return found

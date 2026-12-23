"""The products the vulnerability data names, under their canonical names (``product_name``).

Built from the affected products of the CVE records (lookup keys ``vp`` and
``cpe``; distro packages and package URLs have their own ways). It is derived
data: rebuilt as a whole after each change of the CVE list, and after an update
of the normaliser.

A record without a vendor gets the one its product name starts with, if that is
a vendor other records name: Intel's records say vendor "n/a", product "Intel(R)
PROSet/Wireless WiFi software" (1,710 CVEs against 162 that name Intel).
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import delete, exists, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.bulk import copy_rows, table_of
from bgk_vuln_radar.identity.normalize import Name, canonical, canonical_vendor
from bgk_vuln_radar.models import ProductName, RawRecord, SiteMatch, VulnAffected
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.normalize.cve5 import FEED as CVE5_FEED
from bgk_vuln_radar.normalize.nvd import FEED as NVD_FEED

log = structlog.get_logger(__name__)

#: Lookup keys whose statements name a vendor and a product.
NAMED_KEYS = ("vp", "cpe")
#: The feeds whose records name products.
NAMING_FEEDS = (CVE5_FEED, NVD_FEED)
#: A full rebuild at most this often; in between, new keys are added as the CVE list brings them.
REBUILD_EVERY = timedelta(hours=6)
#: When the worker last rebuilt the table in full (this process; a restart rebuilds once more).
_rebuilt_at: datetime | None = None


async def maintain_product_names(sessionmaker: async_sessionmaker[AsyncSession], since: datetime) -> int:
    """Keep ``product_name`` current after a normalisation: a full rebuild (counts and shown names of every
    product, 5 s over 1.2 GB of affected products in production) at most every ``REBUILD_EVERY``; otherwise
    only the products the records fetched since ``since`` name that the table does not know yet, so a
    first CVE of a product is found by the matching at once. Returns the number of products written."""
    global _rebuilt_at
    now = utcnow()
    if _rebuilt_at is None or now - _rebuilt_at >= REBUILD_EVERY:
        _rebuilt_at = now
        return await rebuild_product_names(sessionmaker)
    return await add_product_names(sessionmaker, since)


async def add_product_names(sessionmaker: async_sessionmaker[AsyncSession], since: datetime) -> int:
    """Add the products named by the CVE and NVD records fetched since ``since`` that ``product_name`` lacks,
    with their count of CVEs so far; the next full rebuild sets the exact counts and shown names."""
    async with sessionmaker() as db:
        await db.execute(text("SELECT pg_advisory_xact_lock(hashtext('bgk_vuln_radar.product_name'))"))
        recent = (
            select(RawRecord.source_id)
            .where(RawRecord.source.in_(NAMING_FEEDS), RawRecord.fetched_at >= since)
            .distinct()
        )
        rows = await db.execute(
            select(
                VulnAffected.key_type,
                VulnAffected.key,
                func.min(VulnAffected.vendor),
                func.min(VulnAffected.product),
                func.count(func.distinct(VulnAffected.vuln_id)),
            )
            .where(
                VulnAffected.key_type.in_(NAMED_KEYS),
                VulnAffected.vuln_id.in_(recent),
                ~exists().where(ProductName.key_type == VulnAffected.key_type, ProductName.key == VulnAffected.key),
            )
            .group_by(VulnAffected.key_type, VulnAffected.key)
        )
        found = rows.all()
        if not found:
            return 0
        vendors = set(await db.scalars(select(ProductName.vendor).distinct()))
        names = _names(found, vendors)
        if names:
            await copy_rows(db, table_of(ProductName), list(names.values()))
        await db.commit()
    log.info("identity.product_names_added", products=len(names))
    return len(names)


def _names(found: Sequence[Any], vendors: set[str]) -> dict[tuple[str, str, str, str], dict[str, Any]]:
    """The ``product_name`` rows of grouped affected products (key type, key, a vendor, a product, CVEs)."""
    names: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for key_type, key, vendor, product, cves in found:
        name = canonical(vendor or "", product or "")
        if not name.vendor:
            name = vendor_from_product(name, vendors)
        if not name.vendor or not name.product:
            continue  # without a vendor, a name alone says too little
        ident = (name.vendor[:300], name.product[:300], key_type, key)
        known = names.get(ident)
        if known is None:
            names[ident] = {
                "vendor": ident[0],
                "product": ident[1],
                "key_type": key_type,
                "key": key,
                "shown_vendor": vendor or "",
                "shown_product": product or "",
                "cves": cves,
            }
        else:
            known["cves"] += cves
    return names


async def rebuild_product_names(sessionmaker: async_sessionmaker[AsyncSession]) -> int:
    """Replace ``product_name`` with the products the affected products name now; returns their number.

    One rebuild at a time: the normalisation of the CVE list and a matching may start one at the same
    moment (2026-10-26, 17:50), and the later one's rows would collide with the earlier one's.
    """
    async with sessionmaker() as db:
        await db.execute(text("SELECT pg_advisory_xact_lock(hashtext('bgk_vuln_radar.product_name'))"))
        rows = await db.execute(
            select(
                VulnAffected.key_type,
                VulnAffected.key,
                func.min(VulnAffected.vendor),
                func.min(VulnAffected.product),
                func.count(func.distinct(VulnAffected.vuln_id)),
            )
            .where(VulnAffected.key_type.in_(NAMED_KEYS))
            .group_by(VulnAffected.key_type, VulnAffected.key)
        )
        found = rows.all()
        vendors = {canonical_vendor(vendor or "") for _, _, vendor, _, _ in found} - {""}
        names = _names(found, vendors)
        await db.execute(delete(ProductName))
        await copy_rows(db, table_of(ProductName), list(names.values()))
        await db.commit()
    log.info("identity.product_names", products=len(names))
    return len(names)


def vendor_from_product(name: Name, vendors: set[str]) -> Name:
    """``intel proset/wireless wifi software`` → vendor ``intel``, if ``intel`` is one of ``vendors``."""
    words = name.product.split()
    for count in (2, 1):
        prefix = " ".join(words[:count])
        if len(words) > count and prefix in vendors:
            return canonical(prefix, name.product)
    return name


async def ensure_product_names(sessionmaker: async_sessionmaker[AsyncSession], version: int) -> None:
    """Build ``product_name`` if it is empty while the CVE list names products (after the update bringing
    it), or if a site was last matched with an older ``version`` of identity resolution (its names change)."""
    async with sessionmaker() as db:
        outdated = await db.scalar(select(SiteMatch.site_id).where(SiteMatch.identity < version).limit(1))
        if outdated is None and await has_product_names(db):
            return
        named = select(VulnAffected.id).where(VulnAffected.key_type.in_(NAMED_KEYS)).limit(1)
        if await db.scalar(named) is None:
            return
    await rebuild_product_names(sessionmaker)


async def has_product_names(db: AsyncSession) -> bool:
    return await db.scalar(select(ProductName.key).limit(1)) is not None

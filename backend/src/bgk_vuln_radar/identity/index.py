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

from typing import Any

import structlog
from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.bulk import copy_rows, table_of
from bgk_vuln_radar.identity.normalize import Name, canonical, canonical_vendor
from bgk_vuln_radar.models import ProductName, SiteMatch, VulnAffected

log = structlog.get_logger(__name__)

#: Lookup keys whose statements name a vendor and a product.
NAMED_KEYS = ("vp", "cpe")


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

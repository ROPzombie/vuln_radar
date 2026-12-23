"""Is each site being matched? A matching that fails does so out of sight: the findings stay as they were.

A site is **overdue** when vulnerability data has come in since its last matching
and that matching is more than ``OVERDUE_AFTER`` old: every normalisation that
changed data queues a matching of all sites, which takes minutes. A site with
software that was never matched is overdue once its software is that old.

On 2026-12-09 nine sites went without a matching for eight hours, behind one
whose matching killed the worker each time; nothing said so.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.models import Site, SiteMatch, Software, SourceState
from bgk_vuln_radar.normalize.runner import NORMALIZERS

#: How old a site's last matching may be while newer vulnerability data waits.
OVERDUE_AFTER = timedelta(hours=6)


@dataclass(frozen=True, slots=True)
class Overdue:
    """A site whose matching is overdue; ``matched_at`` is None for one never matched."""

    slug: str
    matched_at: datetime | None


async def overdue(db: AsyncSession, now: datetime) -> list[Overdue]:
    """The sites with software whose matching is overdue, by slug."""
    changed = await db.scalar(select(func.max(SourceState.last_changed_at)).where(SourceState.name.in_(NORMALIZERS)))
    oldest = select(func.min(Software.first_seen)).where(Software.site_id == Site.id).scalar_subquery()
    sites = await db.execute(
        select(Site.slug, SiteMatch.matched_at, oldest)
        .outerjoin(SiteMatch, SiteMatch.site_id == Site.id)
        .where(oldest.is_not(None))
        .order_by(Site.slug)
    )
    late = now - OVERDUE_AFTER
    found = []
    for slug, matched_at, software_since in sites:
        if matched_at is None:
            if software_since < late:
                found.append(Overdue(slug, None))
        elif matched_at < late and changed is not None and changed > matched_at:
            found.append(Overdue(slug, matched_at))
    return found

"""Software Rapid7 does not see (appliances, services): entries added by hand, and lists from files.

Both are sources of a site's stack beside Rapid7's (``InventorySource``). The
entries added by hand are one source per site, which no import touches; each
team that owns an entry may change it. A list is a source of its own, named by
whoever imports it ("OT appliances"), owned by one team or none, and replaced as
a whole by its next import: entries it keeps keep their findings and triage.
The browser reads the file and sends its rows; the API never parses a file.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import date, datetime

from sqlalchemy import delete, insert, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.inventory.rapid7 import entry_key
from bgk_vuln_radar.models import InventoryImport, InventorySource, Software, SoftwareTeam
from bgk_vuln_radar.models.base import new_id

MANUAL_SOURCE_NAME = "Added by hand"


@dataclass(frozen=True, slots=True)
class Row:
    """One entry as a person or a list names it; an empty version stands for any version."""

    vendor: str
    product: str
    version: str = ""
    platform: str = ""
    exposure: str = "unknown"
    installations: int = 1
    notes: str = ""
    review_by: date | None = None

    @property
    def key(self) -> str:
        return entry_key(self.vendor, self.product, self.version, self.platform, self.exposure)

    def columns(self) -> dict[str, object]:
        return {
            "key": self.key,
            "vendor": self.vendor,
            "product": self.product,
            "version": self.version,
            "platform": self.platform,
            "exposure": self.exposure,
            "installations": self.installations,
        }


async def manual_source(db: AsyncSession, site_id: uuid.UUID) -> InventorySource:
    source = await db.scalar(
        select(InventorySource).where(
            InventorySource.site_id == site_id,
            InventorySource.kind == "manual",
            InventorySource.name == MANUAL_SOURCE_NAME,
        )
    )
    if source is None:
        source = InventorySource(site_id=site_id, kind="manual", name=MANUAL_SOURCE_NAME)
        db.add(source)
        await db.flush()
    return source


async def owners(db: AsyncSession, software_id: uuid.UUID) -> set[uuid.UUID]:
    return set(await db.scalars(select(SoftwareTeam.team_id).where(SoftwareTeam.software_id == software_id)))


async def set_owners(db: AsyncSession, software_id: uuid.UUID, teams: set[uuid.UUID], installations: int) -> None:
    await db.execute(delete(SoftwareTeam).where(SoftwareTeam.software_id == software_id))
    if teams:
        await db.execute(
            insert(SoftwareTeam),
            [{"software_id": software_id, "team_id": team, "installations": installations} for team in sorted(teams)],
        )


async def add_by_hand(
    db: AsyncSession, site_id: uuid.UUID, rows: Sequence[Row], teams: set[uuid.UUID], by: str, now: datetime
) -> tuple[list[uuid.UUID], int]:
    """Add entries by hand. One listed already (the same software, version, platform and exposure) stays as
    it is and gets the teams as owners too.

    Returns:
        The new entries, and how many were listed already.
    """
    source = await manual_source(db, site_id)
    keys = {row.key: row for row in rows}
    rows_found = await db.execute(
        select(Software.key, Software.id).where(Software.source_id == source.id, Software.key.in_(list(keys)))
    )
    existing = {key: entry_id for key, entry_id in rows_found}
    added = []
    for key, row in keys.items():
        if key in existing:
            entry_id = existing[key]
            known = await owners(db, entry_id)
            installations = await db.scalar(select(Software.installations).where(Software.id == entry_id)) or 1
            await set_owners(db, entry_id, known | teams, installations)
            continue
        entry_id = new_id()
        db.add(
            Software(
                id=entry_id,
                site_id=site_id,
                source_id=source.id,
                **row.columns(),
                notes=row.notes or None,
                review_by=row.review_by,
                first_seen=now,
                last_seen=now,
                changed_by=by,
                changed_at=now,
            )
        )
        await db.flush()
        await set_owners(db, entry_id, teams, row.installations)
        added.append(entry_id)
    return added, len(existing)


async def taken(db: AsyncSession, entry: Software, row: Row) -> bool:
    """Whether another entry added by hand is already the software ``row`` names."""
    other = await db.scalar(
        select(Software.id).where(
            Software.source_id == entry.source_id, Software.key == row.key, Software.id != entry.id
        )
    )
    return other is not None


async def change_by_hand(
    db: AsyncSession, entry: Software, row: Row, teams: set[uuid.UUID], by: str, now: datetime
) -> None:
    """Change an entry added by hand; its findings stay where they still apply (with their triage)."""
    for name, value in row.columns().items():
        setattr(entry, name, value)
    entry.notes = row.notes or None
    entry.review_by = row.review_by
    entry.changed_by = by
    entry.changed_at = now
    entry.last_seen = now
    await db.flush()
    await set_owners(db, entry.id, teams, row.installations)


async def store_list(
    db: AsyncSession, source: InventorySource, rows: Sequence[Row], by: str, now: datetime
) -> InventoryImport:
    """Replace a list's entries with ``rows``; its team owns them all. The same software twice is one entry
    with the installations added up."""
    merged: dict[str, Row] = {}
    for row in rows:
        known = merged.get(row.key)
        merged[row.key] = (
            row if known is None else replace(known, installations=known.installations + row.installations)
        )
    first = await db.scalar(select(InventoryImport.id).where(InventoryImport.source_id == source.id).limit(1)) is None
    existing = {
        key: entry_id
        for key, entry_id in await db.execute(select(Software.key, Software.id).where(Software.source_id == source.id))
    }
    inserts, updates, ids = [], [], {}
    for key, row in merged.items():
        if key in existing:
            ids[key] = existing[key]
            updates.append({"id": existing[key], "installations": row.installations, "last_seen": now})
        else:
            ids[key] = new_id()
            inserts.append(
                {
                    "id": ids[key],
                    "site_id": source.site_id,
                    "source_id": source.id,
                    **row.columns(),
                    "first_seen": now,
                    "last_seen": now,
                    "changed_by": by,
                    "changed_at": now,
                }
            )
    gone = [entry_id for key, entry_id in existing.items() if key not in merged]
    if inserts:
        await db.execute(insert(Software), inserts)
    if updates:
        await db.execute(update(Software), updates)
    if gone:
        await db.execute(delete(Software).where(Software.id.in_(gone)))
    await db.execute(
        delete(SoftwareTeam).where(
            SoftwareTeam.software_id.in_(select(Software.id).where(Software.source_id == source.id))
        )
    )
    if source.team_id is not None:
        owned = [
            {"software_id": ids[key], "team_id": source.team_id, "installations": row.installations}
            for key, row in merged.items()
        ]
        await db.execute(insert(SoftwareTeam), owned)
    record = InventoryImport(
        source_id=source.id,
        started_at=now,
        finished_at=now,
        status="done",
        is_baseline=first,
        entries=len(merged),
        added=len(inserts),
        removed=len(gone),
        imported_by=by,
    )
    db.add(record)
    return record

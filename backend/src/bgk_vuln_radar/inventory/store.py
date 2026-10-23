"""Writing a Rapid7 import into the database: each site's stack, and the group catalog."""

from __future__ import annotations

import uuid
from datetime import datetime

import structlog
from sqlalchemy import delete, insert, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.inventory.rapid7 import Machines, Selection, SiteStack, group_sets
from bgk_vuln_radar.models import (
    ExposureGroup,
    InventoryImport,
    InventorySource,
    Rapid7GroupSet,
    SiteRapid7Group,
    Software,
    SoftwareTeam,
    Team,
    TeamRapid7Group,
)
from bgk_vuln_radar.models.base import new_id

log = structlog.get_logger(__name__)

RAPID7_SOURCE_NAME = "Rapid7"
#: Imports in a row an entry may be missing before it is removed (agents miss check-ins).
MISSING_RUNS_LIMIT = 3
#: A selection that suddenly matches fewer machines than this share of the last import is held.
SHRINK_LIMIT = 0.5


async def load_selections(db: AsyncSession) -> list[Selection]:
    """Every site that has Rapid7 asset groups, with its teams' groups."""
    site_groups: dict[uuid.UUID, set[str]] = {}
    for site_id, group in await db.execute(select(SiteRapid7Group.site_id, SiteRapid7Group.group_name)):
        site_groups.setdefault(site_id, set()).add(group)
    team_groups: dict[uuid.UUID, dict[uuid.UUID, set[str]]] = {}
    rows = await db.execute(
        select(Team.site_id, TeamRapid7Group.team_id, TeamRapid7Group.group_name).join(
            Team, Team.id == TeamRapid7Group.team_id
        )
    )
    for site_id, team_id, group in rows:
        team_groups.setdefault(site_id, {}).setdefault(team_id, set()).add(group)
    return [
        Selection(
            site_id,
            frozenset(groups),
            {team: frozenset(g) for team, g in team_groups.get(site_id, {}).items()},
        )
        for site_id, groups in site_groups.items()
    ]


async def load_exposure_groups(db: AsyncSession) -> dict[str, str]:
    return {
        name: exposure for name, exposure in await db.execute(select(ExposureGroup.group_name, ExposureGroup.exposure))
    }


async def rapid7_source(db: AsyncSession, site_id: uuid.UUID) -> InventorySource:
    source = await db.scalar(
        select(InventorySource).where(
            InventorySource.site_id == site_id,
            InventorySource.kind == "rapid7",
            InventorySource.name == RAPID7_SOURCE_NAME,
        )
    )
    if source is None:
        source = InventorySource(site_id=site_id, kind="rapid7", name=RAPID7_SOURCE_NAME)
        db.add(source)
        await db.flush()
    return source


async def store_stack(db: AsyncSession, stack: SiteStack, run_id: int, now: datetime) -> InventoryImport:
    """Replace a site's Rapid7 entries with ``stack``, unless the selection suddenly shrank."""
    site_id = stack.selection.site_id
    source = await rapid7_source(db, site_id)
    last = await db.scalar(
        select(InventoryImport)
        .where(InventoryImport.source_id == source.id, InventoryImport.status == "done")
        .order_by(InventoryImport.id.desc())
        .limit(1)
    )
    coverage = {
        "groups": dict(stack.group_machines.most_common()),
        "teams": {str(team): len(machines) for team, machines in stack.team_machines.items()},
    }
    record = InventoryImport(
        source_id=source.id,
        rapid7_run_id=run_id,
        started_at=now,
        finished_at=now,
        status="done",
        is_baseline=last is None,
        machines=len(stack.machines),
        machines_with_software=len(stack.machines_with_software),
        coverage=coverage,
    )
    # A renamed asset group or a broken export must not empty a site: keep what it had.
    if not stack.machines or (last is not None and len(stack.machines) < last.machines * SHRINK_LIMIT):
        record.status = "held"
        record.is_baseline = False
        before = last.machines if last is not None else 0
        record.message = (
            f"the selection matched {len(stack.machines)} machines (last import: {before}); "
            "the software of the last import was kept. Check the site's asset groups."
        )
        log.warning("rapid7.import_held", site_id=str(site_id), machines=len(stack.machines), before=before)
        db.add(record)
        return record

    existing = {
        key: (entry_id, missing)
        for entry_id, key, missing in await db.execute(
            select(Software.id, Software.key, Software.missing_runs).where(Software.source_id == source.id)
        )
    }
    inserts, updates, ids = [], [], {}
    for entry in stack.entries.values():
        key = entry.key
        values = {
            "installations": len(entry.machines),
            "certainty": entry.certainty,
            "family": entry.family,
            "type": entry.type,
            "os_type": entry.os_type,
            "last_seen": now,
            "missing_runs": 0,
        }
        if key in existing:
            ids[key] = existing[key][0]
            updates.append({"id": existing[key][0], **values})
        else:
            ids[key] = new_id()
            inserts.append(
                {
                    "id": ids[key],
                    "site_id": site_id,
                    "source_id": source.id,
                    "key": key,
                    "vendor": entry.vendor,
                    "product": entry.product,
                    "version": entry.version,
                    "platform": entry.platform,
                    "os_family": entry.os_family,
                    "exposure": entry.exposure,
                    "is_os": entry.is_os,
                    "first_seen": now,
                    **values,
                }
            )
    gone, missing = [], []
    for key, (entry_id, missing_runs) in existing.items():
        if key in ids:
            continue
        if missing_runs + 1 >= MISSING_RUNS_LIMIT:
            gone.append(entry_id)
        else:
            missing.append({"id": entry_id, "missing_runs": missing_runs + 1})
    if inserts:
        await db.execute(insert(Software), inserts)
    for batch in (updates, missing):  # by primary key; one statement shape per batch
        if batch:
            await db.execute(update(Software), batch)
    if gone:
        await db.execute(delete(Software).where(Software.id.in_(gone)))

    # Ownership follows the teams' asset groups as they are today.
    await db.execute(
        delete(SoftwareTeam).where(
            SoftwareTeam.software_id.in_(select(Software.id).where(Software.source_id == source.id))
        )
    )
    owners = [
        {"software_id": ids[entry.key], "team_id": team, "installations": count}
        for entry in stack.entries.values()
        for team, count in stack.team_installations(entry).items()
    ]
    if owners:
        await db.execute(insert(SoftwareTeam), owners)

    record.entries = len(stack.entries)
    record.added = len(inserts)
    record.removed = len(gone)
    record.missing = len(missing)
    db.add(record)
    return record


async def store_catalog(db: AsyncSession, machines: Machines, machines_with_software: set[int]) -> None:
    """Replace the asset-group catalog with the counts of this export."""
    await db.execute(delete(Rapid7GroupSet))
    rows = [
        {"groups": groups, "machines": count, "machines_with_software": with_software}
        for groups, count, with_software in group_sets(machines, machines_with_software)
    ]
    if rows:
        await db.execute(insert(Rapid7GroupSet), rows)

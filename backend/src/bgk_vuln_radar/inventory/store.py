"""Writing a Rapid7 import into the database: each site's stack, and the group catalog."""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Mapping
from datetime import datetime
from typing import Any

import structlog
from sqlalchemy import delete, insert, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.core.bulk import copy_rows, table_of
from bgk_vuln_radar.inventory.detections import Detection
from bgk_vuln_radar.inventory.rapid7 import Machines, Selection, SiteStack, group_sets
from bgk_vuln_radar.models import (
    ExposureGroup,
    InventoryImport,
    InventorySource,
    Rapid7Detection,
    Rapid7DetectionTeam,
    Rapid7GroupSet,
    SiteRapid7Group,
    Software,
    SoftwareTeam,
    Team,
    TeamRapid7Group,
)
from bgk_vuln_radar.models.base import new_id
from bgk_vuln_radar.normalize.ranges import natural_key

log = structlog.get_logger(__name__)

RAPID7_SOURCE_NAME = "Rapid7"
#: Imports in a row an entry may be missing before it is removed (agents miss check-ins).
MISSING_RUNS_LIMIT = 3
#: An unchanged selection that suddenly matches fewer machines than this share of the last import is held.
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


async def store_stack(
    db: AsyncSession, stack: SiteStack, run_id: int, now: datetime, exposures: Mapping[str, str] | None = None
) -> InventoryImport:
    """Replace a site's Rapid7 entries with ``stack``, unless its unchanged selection suddenly shrank.

    ``exposures``: the asset groups that stand for an exposure, as the import used them. Software whose
    exposure changed stays the same entry, with its findings and their triage. Where admins chose the groups'
    exposures anew since the last import, the matching after it brings no news of the entries that moved
    (``Software.changed_at``); a machine that went into the DMZ is news as before.
    """
    site_id = stack.selection.site_id
    source = await rapid7_source(db, site_id)
    last = await db.scalar(
        select(InventoryImport)
        .where(InventoryImport.source_id == source.id, InventoryImport.status == "done")
        .order_by(InventoryImport.id.desc())
        .limit(1)
    )
    coverage = {
        "selection": sorted(stack.selection.groups),
        "groups": dict(stack.group_machines.most_common()),
        "teams": {str(team): len(machines) for team, machines in stack.team_machines.items()},
        "exposures": dict(sorted((exposures or {}).items())),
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
    # A renamed asset group or a broken export must not empty a site: keep what it had. A
    # selection an admin changed may shrink it (imports from before this rule recorded none).
    shrank = (
        last is not None
        and last.coverage.get("selection") == coverage["selection"]
        and len(stack.machines) < last.machines * SHRINK_LIMIT
    )
    if not stack.machines or shrank:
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

    remapped = last is not None and last.coverage.get("exposures") != coverage["exposures"]
    rows = await db.execute(
        select(
            Software.id,
            Software.key,
            Software.missing_runs,
            Software.vendor,
            Software.product,
            Software.version,
            Software.platform,
            Software.exposure,
            Software.is_os,
        ).where(Software.source_id == source.id)
    )
    existing = {row.key: row for row in rows}
    seen = {entry.key for entry in stack.entries.values()}
    # Entries the import no longer has, by what they are but their exposure: their software may have moved.
    vacated: dict[tuple[object, ...], list[str]] = defaultdict(list)
    # The same, by what they are but their version: the same product on the same platform and exposure
    # with another version is the same software, updated (the newest old version first).
    outdated: dict[tuple[object, ...], list[Any]] = defaultdict(list)
    for row in existing.values():
        if row.key not in seen:
            vacated[(row.vendor, row.product, row.version, row.platform, row.is_os)].append(row.key)
            outdated[(row.vendor, row.product, row.platform, row.exposure, row.is_os)].append(row)
    for candidates in outdated.values():
        candidates.sort(key=lambda row: natural_key(row.version), reverse=True)
    known = {(row.vendor, row.product, row.version, row.platform, row.is_os) for row in existing.values()}
    inserts, updates, moves, replaced, ids = [], [], [], [], {}
    # Where the machines of one entry now have two exposures, the larger part keeps the entry.
    for entry in sorted(stack.entries.values(), key=lambda entry: -len(entry.machines)):
        key, what = entry.key, (entry.vendor, entry.product, entry.version, entry.platform, entry.is_os)
        values = {
            "installations": len(entry.machines),
            "certainty": entry.certainty,
            "family": entry.family,
            "type": entry.type,
            "os_type": entry.os_type,
            "last_seen": now,
            "missing_runs": 0,
        }
        line = (entry.vendor, entry.product, entry.platform, entry.exposure, entry.is_os)
        if key in existing:
            ids[key] = existing[key].id
            updates.append({"id": existing[key].id, **values})
        elif moved_keys := [k for k in vacated.get(what, []) if k in existing]:
            moved = existing.pop(moved_keys[0])
            ids[key] = moved.id
            changed = now if remapped else None
            moves.append({"id": moved.id, "key": key, "exposure": entry.exposure, "changed_at": changed, **values})
        elif old_rows := [row for row in outdated.get(line, []) if row.key in existing]:
            # Updated (or downgraded): the entry keeps its row and its findings with their triage; the
            # matching after the import resolves the findings the new version is not affected by.
            old = existing.pop(old_rows[0].key)
            ids[key] = old.id
            replaced.append(
                {
                    "id": old.id,
                    "key": key,
                    "version": entry.version,
                    "replaced_version": old.version,
                    "replaced_at": now,
                    **values,
                }
            )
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
                    # Software the site had, on machines of another exposure now.
                    "changed_at": now if remapped and what in known else None,
                    **values,
                }
            )
    gone, missing = [], []
    for key, row in existing.items():
        if key in ids:
            continue
        if row.missing_runs + 1 >= MISSING_RUNS_LIMIT:
            gone.append(row.id)
        else:
            missing.append({"id": row.id, "missing_runs": row.missing_runs + 1})
    if inserts:
        await db.execute(insert(Software), inserts)
    for batch in (updates, moves, replaced, missing):  # by primary key; one statement shape per batch
        if batch:
            await db.execute(update(Software), batch)
    if moves:
        log.info("rapid7.exposure_moved", site_id=str(site_id), entries=len(moves), remapped=remapped)
    if replaced:
        log.info("rapid7.version_changed", site_id=str(site_id), entries=len(replaced))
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
    record.replaced = len(replaced)
    record.missing = len(missing)
    db.add(record)
    return record


async def store_detections(db: AsyncSession, site_id: uuid.UUID, detections: list[Detection], now: datetime) -> None:
    """Replace a site's Rapid7 detections; its teams' counts go with them."""
    await db.execute(delete(Rapid7Detection).where(Rapid7Detection.site_id == site_id))
    rows = [
        {
            "site_id": site_id,
            "cve_id": detection.cve_id,
            "rapid7_ids": detection.rapid7_ids,
            "machines": detection.machines,
            "first_found": detection.first_found,
            "imported_at": now,
        }
        for detection in detections
    ]
    await copy_rows(db, table_of(Rapid7Detection), rows)
    teams = [
        {
            "site_id": site_id,
            "cve_id": detection.cve_id,
            "team_id": team,
            "rapid7_ids": names,
            "machines": count,
            "first_found": first_found,
        }
        for detection in detections
        for team, (count, names, first_found) in detection.teams.items()
    ]
    await copy_rows(db, table_of(Rapid7DetectionTeam), teams)


async def store_catalog(db: AsyncSession, machines: Machines, machines_with_software: set[int]) -> None:
    """Replace the asset-group catalog with the counts of this export."""
    await db.execute(delete(Rapid7GroupSet))
    rows = [
        {"groups": groups, "machines": count, "machines_with_software": with_software}
        for groups, count, with_software in group_sets(machines, machines_with_software)
    ]
    if rows:
        await db.execute(insert(Rapid7GroupSet), rows)

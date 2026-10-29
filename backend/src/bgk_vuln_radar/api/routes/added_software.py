"""Software Rapid7 does not see: entries added by hand, and lists from files (``inventory/added.py``).

Analysts add and change them: the site's analysts and owners all of them,
analysts of teams those of their teams (``SiteAccess.may_own``). Each change is
in the audit log and queues a matching of the site; the findings it brings are
listed at once, without news.
"""

from __future__ import annotations

import uuid
from dataclasses import replace
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import delete, func, select

from bgk_vuln_radar.api.deps import DbSession, SiteAccess, audit_context, site_access
from bgk_vuln_radar.core import audit
from bgk_vuln_radar.inventory.added import Row, add_by_hand, change_by_hand, owners, store_list, taken
from bgk_vuln_radar.models import InventoryImport, InventorySource, Software, Team
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.schemas.inventory import (
    AddedSoftwareIn,
    ImportOut,
    ListRowIn,
    ListTeamOut,
    SoftwareAddIn,
    SoftwareAddOut,
    SoftwareChangeIn,
    SoftwareListIn,
    SoftwareListOut,
)
from bgk_vuln_radar.worker.app import defer_match

router = APIRouter(prefix="/api/sites/{slug}", tags=["inventory"])

Visitor = Annotated[SiteAccess, Depends(site_access("viewer", teams=True))]
Analyst = Annotated[SiteAccess, Depends(site_access("analyst", teams=True))]


def _row(entry: AddedSoftwareIn | ListRowIn) -> Row:
    row = Row(entry.vendor, entry.product, entry.version, entry.platform, entry.exposure, entry.installations)
    return replace(row, notes=entry.notes, review_by=entry.review_by) if isinstance(entry, AddedSoftwareIn) else row


async def _teams(db: DbSession, access: SiteAccess, slugs: list[str]) -> dict[uuid.UUID, Team]:
    teams = {team.slug: team for team in await db.scalars(select(Team).where(Team.site_id == access.site.id))}
    unknown = sorted(set(slugs) - set(teams))
    if unknown:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"no such team: {', '.join(unknown)}")
    return {teams[slug].id: teams[slug] for slug in slugs}


def _refuse(access: SiteAccess) -> HTTPException:
    if access.analyst_teams():
        return HTTPException(
            status.HTTP_403_FORBIDDEN, "analysts of teams name their own teams, and change only theirs"
        )
    return HTTPException(status.HTTP_403_FORBIDDEN, "needs the analyst role for this software")


async def _added_by_hand(db: DbSession, access: SiteAccess, software_id: uuid.UUID) -> tuple[Software, set[uuid.UUID]]:
    """An entry added by hand that the caller sees, and its teams."""
    entry = await db.scalar(
        select(Software)
        .join(InventorySource, InventorySource.id == Software.source_id)
        .where(Software.id == software_id, Software.site_id == access.site.id, InventorySource.kind == "manual")
    )
    teams = await owners(db, entry.id) if entry is not None else set()
    if entry is None or access.role_for(teams) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such software added by hand")
    return entry, teams


@router.post("/software", status_code=status.HTTP_201_CREATED)
async def add_software(body: SoftwareAddIn, request: Request, access: Analyst, db: DbSession) -> SoftwareAddOut:
    """Add software by hand, one entry or many (pasted lines); each listed already gets the teams too."""
    teams = await _teams(db, access, body.teams)
    if not access.may_own(set(), set(teams), new=True):
        raise _refuse(access)
    who = access.auth.user.display_name
    rows = [_row(entry) for entry in body.entries]
    added, existing = await add_by_hand(db, access.site.id, rows, set(teams), who, utcnow())
    audit.record(
        db,
        "software.add",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="site",
        target_id=access.site.id,
        site_id=access.site.id,
        details={
            "entries": [f"{row.vendor} {row.product} {row.version}".strip() for row in rows][:50],
            "teams": sorted(team.slug for team in teams.values()),
            "added": len(added),
            "existing": existing,
        },
    )
    await db.commit()
    await defer_match(request.app.state.jobs, access.site.id)
    return SoftwareAddOut(added=len(added), existing=existing)


@router.put("/software/{software_id}", status_code=status.HTTP_204_NO_CONTENT)
async def change_software(
    software_id: uuid.UUID, body: SoftwareChangeIn, request: Request, access: Analyst, db: DbSession
) -> Response:
    """Change software added by hand: what it is, its teams, the note, the day to confirm it."""
    entry, before = await _added_by_hand(db, access, software_id)
    teams = await _teams(db, access, body.teams)
    if not access.may_own(before, set(teams)):
        raise _refuse(access)
    row = _row(body)
    if await taken(db, entry, row):
        raise HTTPException(status.HTTP_409_CONFLICT, "this software is added by hand already")
    was = f"{entry.vendor} {entry.product} {entry.version}".strip()
    await change_by_hand(db, entry, row, set(teams), access.auth.user.display_name, utcnow())
    audit.record(
        db,
        "software.change",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="software",
        target_id=entry.id,
        site_id=access.site.id,
        details={
            "was": was,
            "now": f"{row.vendor} {row.product} {row.version}".strip(),
            "teams": sorted(team.slug for team in teams.values()),
        },
    )
    await db.commit()
    await defer_match(request.app.state.jobs, access.site.id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.delete("/software/{software_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_software(software_id: uuid.UUID, request: Request, access: Analyst, db: DbSession) -> Response:
    """Remove software added by hand; its findings resolve with the next matching ("software removed")."""
    entry, teams = await _added_by_hand(db, access, software_id)
    if not access.may_remove(teams):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "other teams own it too: remove your team from it instead")
    audit.record(
        db,
        "software.remove",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="software",
        target_id=entry.id,
        site_id=access.site.id,
        details={"software": f"{entry.vendor} {entry.product} {entry.version}".strip()},
    )
    await db.execute(delete(Software).where(Software.id == entry.id))
    await db.commit()
    await defer_match(request.app.state.jobs, access.site.id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


async def _list_out(db: DbSession, access: SiteAccess, source: InventorySource) -> SoftwareListOut:
    team = await db.get(Team, source.team_id) if source.team_id is not None else None
    entries = await db.scalar(select(func.count()).where(Software.source_id == source.id)) or 0
    last = await db.scalar(
        select(InventoryImport)
        .where(InventoryImport.source_id == source.id)
        .order_by(InventoryImport.id.desc())
        .limit(1)
    )
    owned = {source.team_id} if source.team_id is not None else set()
    return SoftwareListOut(
        id=source.id,
        name=source.name,
        team=ListTeamOut(slug=team.slug, name=team.name) if team is not None else None,
        entries=entries,
        last_import=ImportOut.model_validate(last) if last is not None else None,
        may_change=access.may_remove(owned),
    )


@router.get("/lists")
async def software_lists(access: Visitor, db: DbSession) -> list[SoftwareListOut]:
    """The site's lists of software from files; members of teams see their teams' lists."""
    query = select(InventorySource).where(InventorySource.site_id == access.site.id, InventorySource.kind == "file")
    if not access.whole_site:
        query = query.where(InventorySource.team_id.in_(list(access.team_roles)))
    return [await _list_out(db, access, source) for source in await db.scalars(query.order_by(InventorySource.name))]


@router.post("/lists")
async def import_list(body: SoftwareListIn, request: Request, access: Analyst, db: DbSession) -> SoftwareListOut:
    """Import a list of software (rows the browser read from a file): it replaces the list of that name."""
    teams = await _teams(db, access, [body.team] if body.team else [])
    team_id = next(iter(teams), None)
    source = await db.scalar(
        select(InventorySource).where(
            InventorySource.site_id == access.site.id,
            InventorySource.kind == "file",
            func.lower(InventorySource.name) == body.name.lower(),
        )
    )
    before = {source.team_id} if source is not None and source.team_id is not None else set()
    if not access.may_own(before, set(teams), new=source is None):
        raise _refuse(access)
    if source is None:
        source = InventorySource(site_id=access.site.id, kind="file", name=body.name, team_id=team_id)
        db.add(source)
        await db.flush()
    source.team_id = team_id
    who = access.auth.user.display_name
    record = await store_list(db, source, [_row(row) for row in body.rows], who, utcnow())
    audit.record(
        db,
        "software_list.import",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="inventory_source",
        target_id=source.id,
        site_id=access.site.id,
        details={
            "name": source.name,
            "team": body.team,
            "entries": record.entries,
            "added": record.added,
            "removed": record.removed,
        },
    )
    await db.commit()
    await defer_match(request.app.state.jobs, access.site.id)
    return await _list_out(db, access, source)


@router.delete("/lists/{list_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_list(list_id: uuid.UUID, request: Request, access: Analyst, db: DbSession) -> Response:
    """Remove a list and its software; their findings resolve with the next matching."""
    source = await db.scalar(
        select(InventorySource).where(
            InventorySource.id == list_id, InventorySource.site_id == access.site.id, InventorySource.kind == "file"
        )
    )
    owned = {source.team_id} if source is not None and source.team_id is not None else set()
    if source is None or access.role_for(owned) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such list")
    if not access.may_remove(owned):
        raise _refuse(access)
    audit.record(
        db,
        "software_list.remove",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="inventory_source",
        target_id=source.id,
        site_id=access.site.id,
        details={"name": source.name},
    )
    await db.execute(delete(InventorySource).where(InventorySource.id == source.id))
    await db.commit()
    await defer_match(request.app.state.jobs, access.site.id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)

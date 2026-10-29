"""A site's software: its Rapid7 selection, its software entries and their summary.

Members of a site's teams see only the entries their teams own; people with a
role in the whole site, and admins, see everything, including entries no team
owns. Only admins choose a site's asset groups: that decides whose software it
sees.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import Select, and_, delete, distinct, exists, func, or_, select, update

from bgk_vuln_radar.api.deps import DbSession, SiteAccess, audit_context, site_access
from bgk_vuln_radar.core import audit
from bgk_vuln_radar.inventory.catalog import group_totals, groups_within, load_group_sets
from bgk_vuln_radar.inventory.noise import filtered
from bgk_vuln_radar.inventory.store import RAPID7_SOURCE_NAME
from bgk_vuln_radar.models import (
    Finding,
    InventoryImport,
    InventorySource,
    Site,
    SiteRapid7Group,
    Software,
    SoftwareTeam,
    Team,
)
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.models.finding import OPEN_STATUSES
from bgk_vuln_radar.schemas.inventory import (
    CountOut,
    GroupCountOut,
    GroupSelection,
    ImportOut,
    NoiseFilterIn,
    NoiseFilterOut,
    NoiseKindOut,
    Origin,
    SiteRapid7Out,
    SoftwareOut,
    SoftwarePage,
    SoftwareSummaryOut,
    SoftwareTeamOut,
)
from bgk_vuln_radar.worker.app import defer_match

router = APIRouter(prefix="/api/sites/{slug}", tags=["inventory"])

# Software lists are filtered per team below; the selection is for whole-site roles.
Visitor = Annotated[SiteAccess, Depends(site_access("viewer", teams=True))]
SiteViewer = Annotated[SiteAccess, Depends(site_access("viewer"))]
Owner = Annotated[SiteAccess, Depends(site_access("owner"))]


async def site_groups(db: DbSession, site_id: uuid.UUID) -> list[str]:
    rows = await db.scalars(
        select(SiteRapid7Group.group_name)
        .where(SiteRapid7Group.site_id == site_id)
        .order_by(SiteRapid7Group.group_name)
    )
    return list(rows.all())


async def _last_import(db: DbSession, site_id: uuid.UUID) -> ImportOut | None:
    record = await db.scalar(
        select(InventoryImport)
        .join(InventorySource, InventorySource.id == InventoryImport.source_id)
        .where(InventorySource.site_id == site_id, InventorySource.name == RAPID7_SOURCE_NAME)
        .order_by(InventoryImport.id.desc())
        .limit(1)
    )
    return ImportOut.model_validate(record) if record is not None else None


async def _rapid7_out(db: DbSession, site_id: uuid.UUID) -> SiteRapid7Out:
    groups = await site_groups(db, site_id)
    within = groups_within(await load_group_sets(db), groups)
    return SiteRapid7Out(
        groups=groups,
        site_groups=[
            GroupCountOut(name=name, machines=machines)
            for name, machines in sorted(within.items(), key=lambda item: item[0].lower())
        ],
        last_import=await _last_import(db, site_id),
    )


@router.get("/rapid7")
async def get_rapid7(access: SiteViewer, db: DbSession) -> SiteRapid7Out:
    """The site's asset groups, the groups found on its machines, and its last import."""
    return await _rapid7_out(db, access.site.id)


@router.put("/rapid7")
async def set_rapid7(body: GroupSelection, request: Request, access: Owner, db: DbSession) -> SiteRapid7Out:
    """Choose the asset groups whose machines make up the site (admins only). Takes effect at the next import."""
    if not access.auth.user.is_admin:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "only admins choose a site's asset groups")
    known = group_totals(await load_group_sets(db))
    unknown = sorted(set(body.groups) - set(known))
    if unknown:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"not in the last export: {', '.join(unknown)}")
    await db.execute(delete(SiteRapid7Group).where(SiteRapid7Group.site_id == access.site.id))
    for group in sorted(set(body.groups)):
        db.add(SiteRapid7Group(site_id=access.site.id, group_name=group))
    audit.record(
        db,
        "site.rapid7_groups",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="site",
        target_id=access.site.id,
        site_id=access.site.id,
        details={"groups": sorted(set(body.groups))},
    )
    await db.commit()
    return await _rapid7_out(db, access.site.id)


def _visible(access: SiteAccess) -> Select[Software]:
    """The site's entries the caller may see."""
    query = select(Software).where(Software.site_id == access.site.id)
    if not access.whole_site:
        owned = select(SoftwareTeam.software_id).where(SoftwareTeam.team_id.in_(list(access.team_roles)))
        query = query.where(Software.id.in_(owned))
    return query


async def _team(db: DbSession, access: SiteAccess, team_slug: str) -> Team:
    team = await db.scalar(select(Team).where(Team.site_id == access.site.id, Team.slug == team_slug))
    if team is None or not (access.whole_site or team.id in access.team_roles):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such team")
    return team


@router.get("/software")
async def list_software(
    access: Visitor,
    db: DbSession,
    q: Annotated[str | None, Query(max_length=100)] = None,
    platform: Annotated[str | None, Query(max_length=200)] = None,
    exposure: Annotated[str | None, Query(max_length=20)] = None,
    team: Annotated[str | None, Query(max_length=40)] = None,
    unassigned: bool = False,
    os: bool | None = None,
    origin: Origin | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> SoftwarePage:
    """The site's software entries, filtered; sorted by product, vendor and version."""
    query = _visible(access)
    if origin is not None:
        query = query.where(Software.source_id.in_(select(InventorySource.id).where(InventorySource.kind == origin)))
    if q:
        query = query.where(
            or_(
                Software.product.icontains(q, autoescape=True),
                Software.vendor.icontains(q, autoescape=True),
                Software.version.icontains(q, autoescape=True),
            )
        )
    if platform is not None:
        query = query.where(Software.platform == platform)
    if exposure is not None:
        query = query.where(Software.exposure == exposure)
    if os is not None:
        query = query.where(Software.is_os.is_(os))
    if team is not None:
        team_id = (await _team(db, access, team)).id
        query = query.where(Software.id.in_(select(SoftwareTeam.software_id).where(SoftwareTeam.team_id == team_id)))
    if unassigned:
        if not access.whole_site:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "unassigned software is for roles of the whole site")
        query = query.where(~exists().where(SoftwareTeam.software_id == Software.id))
    total = await db.scalar(select(func.count()).select_from(query.subquery())) or 0
    entries = (
        await db.scalars(
            query.order_by(Software.product, Software.vendor, Software.version, Software.platform)
            .limit(limit)
            .offset(offset)
        )
    ).all()
    owners: dict[uuid.UUID, list[SoftwareTeamOut]] = {}
    owner_ids: dict[uuid.UUID, set[uuid.UUID]] = {}
    sources: dict[uuid.UUID, InventorySource] = {}
    if entries:
        rows = select(SoftwareTeam.software_id, Team.id, Team.slug, Team.name, SoftwareTeam.installations).join(
            Team, Team.id == SoftwareTeam.team_id
        )
        rows = rows.where(SoftwareTeam.software_id.in_([entry.id for entry in entries]))
        if not access.whole_site:  # different teams only see their own
            rows = rows.where(SoftwareTeam.team_id.in_(list(access.team_roles)))
        for software_id, team_id, slug, name, installations in await db.execute(rows.order_by(Team.name)):
            owners.setdefault(software_id, []).append(
                SoftwareTeamOut(slug=slug, name=name, installations=installations)
            )
            owner_ids.setdefault(software_id, set()).add(team_id)
        found = await db.scalars(select(InventorySource).where(InventorySource.id.in_({e.source_id for e in entries})))
        sources = {source.id: source for source in found}

    def out(entry: Software) -> SoftwareOut:
        source, teams = sources[entry.source_id], owner_ids.get(entry.id, set())
        return SoftwareOut.model_validate(
            {
                **_columns(entry),
                "teams": owners.get(entry.id, []),
                "origin": source.kind,
                "source": source.name,
                # The caller's teams among the owners decide, as among all of them.
                "may_change": source.kind == "manual" and access.may_own(teams, teams),
                "filtered": filtered(entry.type, entry.family, access.site.noise_filter),
            }
        )

    return SoftwarePage(total=total, items=[out(entry) for entry in entries])


#: Fields of ``SoftwareOut`` that are not the entry's columns.
_DERIVED = frozenset({"teams", "origin", "source", "may_change", "filtered"})


def _columns(entry: Software) -> dict[str, Any]:
    return {column: getattr(entry, column) for column in SoftwareOut.model_fields if column not in _DERIVED}


@router.get("/software/summary")
async def software_summary(access: Visitor, db: DbSession) -> SoftwareSummaryOut:
    """Totals of what the caller sees: entries, installations, platforms, exposures."""
    visible = _visible(access).subquery()
    entries, installations = (
        await db.execute(select(func.count(), func.coalesce(func.sum(visible.c.installations), 0)))
    ).one()

    async def counts(column: Any) -> list[CountOut]:
        rows = await db.execute(select(column, func.count()).group_by(column).order_by(func.count().desc(), column))
        return [CountOut(name=name, entries=count) for name, count in rows]

    unassigned = None
    if access.whole_site:
        unassigned = await db.scalar(
            select(func.count())
            .select_from(Software)
            .where(and_(Software.site_id == access.site.id, ~exists().where(SoftwareTeam.software_id == Software.id)))
        )
    return SoftwareSummaryOut(
        entries=entries,
        installations=installations,
        platforms=await counts(visible.c.platform),
        exposures=await counts(visible.c.exposure),
        unassigned=unassigned,
        last_import=await _last_import(db, access.site.id),
    )


async def _noise(db: DbSession, site: Site) -> NoiseFilterOut:
    with_findings = func.count(distinct(Software.id)).filter(Finding.id.is_not(None))
    rows = await db.execute(
        select(Software.type, Software.family, func.count(distinct(Software.id)), with_findings, func.count(Finding.id))
        .select_from(Software)
        .outerjoin(Finding, and_(Finding.software_id == Software.id, Finding.status.in_(OPEN_STATUSES)))
        .where(Software.site_id == site.id, or_(Software.type != "", Software.family != ""))
        .group_by(Software.type, Software.family)
    )
    named = {(item.get("type", ""), item.get("family", "")) for item in site.noise_filter}
    kinds = {
        (kind, family): NoiseKindOut(
            type=kind,
            family=family,
            entries=entries,
            with_findings=affected,
            findings=findings,
            in_filter=(kind, family) in named,
            filtered=filtered(kind, family, site.noise_filter),
        )
        for kind, family, entries, affected, findings in rows
    }
    for kind, family in named - set(kinds):  # named by the filter, on none of the site's software (yet)
        kinds[(kind, family)] = NoiseKindOut(
            type=kind, family=family, entries=0, with_findings=0, findings=0, in_filter=True, filtered=True
        )
    order = sorted(kinds.values(), key=lambda k: (not k.in_filter, -k.entries, k.type.lower(), k.family.lower()))
    return NoiseFilterOut(kinds=order)


@router.get("/noise")
async def get_noise(access: SiteViewer, db: DbSession) -> NoiseFilterOut:
    """The kinds of software Rapid7 reports on the site, with counts, and those its noise filter leaves out."""
    return await _noise(db, access.site)


@router.put("/noise")
async def set_noise(body: NoiseFilterIn, request: Request, access: Owner, db: DbSession) -> NoiseFilterOut:
    """Choose the kinds the site leaves out (its owners); the matching that starts at once takes them out, or
    back in: whoever switched a kind back on knows what comes back (no news, ``Software.changed_at``)."""
    before = access.site.noise_filter
    after = list({(k.type, k.family): {"type": k.type, "family": k.family} for k in body.kinds}.values())
    access.site.noise_filter = after
    rows = await db.execute(
        select(Software.id, Software.type, Software.family).where(Software.site_id == access.site.id)
    )
    flipped = [
        row.id for row in rows if filtered(row.type, row.family, before) != filtered(row.type, row.family, after)
    ]
    if flipped:
        await db.execute(update(Software).where(Software.id.in_(flipped)).values(changed_at=utcnow()))
    audit.record(
        db,
        "site.noise_filter",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="site",
        target_id=access.site.id,
        site_id=access.site.id,
        details={"before": before, "after": after},
    )
    await db.commit()
    await defer_match(request.app.state.jobs, access.site.id)
    return await _noise(db, access.site)

"""The Rapid7 import, for admins: runs, the asset-group catalog, exposures and selection previews."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import delete, select

from bgk_vuln_radar.api.deps import AdminAuth, DbSession, audit_context
from bgk_vuln_radar.core import audit
from bgk_vuln_radar.inventory.catalog import group_totals, load_group_sets, selected
from bgk_vuln_radar.models import ExposureGroup, Rapid7Run, Site, SiteRapid7Group
from bgk_vuln_radar.schemas.inventory import (
    ExposureUpdate,
    OverlapOut,
    PreviewOut,
    PreviewRequest,
    Rapid7GroupOut,
    Rapid7RunOut,
    Rapid7StatusOut,
)
from bgk_vuln_radar.schemas.sources import RunRequested
from bgk_vuln_radar.worker.app import defer_rapid7

router = APIRouter(prefix="/api/rapid7", tags=["rapid7"])


@router.get("")
async def rapid7_status(admin: AdminAuth, db: DbSession) -> Rapid7StatusOut:
    """The last runs and the size of the last export."""
    runs = (await db.scalars(select(Rapid7Run).order_by(Rapid7Run.id.desc()).limit(10))).all()
    sets = await load_group_sets(db)
    return Rapid7StatusOut(
        runs=[Rapid7RunOut.model_validate(run) for run in runs],
        groups=len(group_totals(sets)),
        machines=sum(entry.machines for entry in sets),
        machines_with_software=sum(entry.machines_with_software for entry in sets),
    )


@router.post("/sync", status_code=status.HTTP_202_ACCEPTED)
async def request_sync(request: Request, admin: AdminAuth, db: DbSession) -> RunRequested:
    """Run the import now instead of waiting for 05:00."""
    queued = await defer_rapid7(request.app.state.jobs, trigger=admin.user.display_name)
    audit.record(db, "rapid7.sync", actor=admin.user, context=audit_context(request), details={"queued": queued})
    await db.commit()
    return RunRequested(queued=queued)


async def _groups(db: DbSession) -> list[Rapid7GroupOut]:
    totals = group_totals(await load_group_sets(db))
    exposures = {
        name: exposure for name, exposure in await db.execute(select(ExposureGroup.group_name, ExposureGroup.exposure))
    }
    sites: dict[str, list[str]] = {}
    for group, slug in await db.execute(
        select(SiteRapid7Group.group_name, Site.slug).join(Site, Site.id == SiteRapid7Group.site_id).order_by(Site.slug)
    ):
        sites.setdefault(group, []).append(slug)
    return [
        Rapid7GroupOut.model_validate(
            {
                "name": name,
                "machines": machines,
                "machines_with_software": with_software,
                "exposure": exposures.get(name),
                "sites": sites.get(name, []),
            }
        )
        for name, (machines, with_software) in sorted(totals.items(), key=lambda item: item[0].lower())
    ]


@router.get("/groups")
async def list_groups(admin: AdminAuth, db: DbSession) -> list[Rapid7GroupOut]:
    """Every asset group of the last export, with its machines, exposure and the sites that select it."""
    return await _groups(db)


@router.put("/exposure")
async def set_exposure(body: ExposureUpdate, request: Request, admin: AdminAuth, db: DbSession) -> Rapid7GroupOut:
    """Let an asset group stand for an exposure (internet-facing, DMZ, internal), or for none.

    Takes effect at the next import.
    """
    if body.group not in group_totals(await load_group_sets(db)):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such asset group in the last export")
    await db.execute(delete(ExposureGroup).where(ExposureGroup.group_name == body.group))
    if body.exposure is not None:
        db.add(ExposureGroup(group_name=body.group, exposure=body.exposure))
    audit.record(
        db,
        "rapid7.exposure",
        actor=admin.user,
        context=audit_context(request),
        target_type="asset_group",
        target_id=body.group[:128],
        details={"group": body.group, "exposure": body.exposure},
    )
    await db.commit()
    return next(group for group in await _groups(db) if group.name == body.group)


@router.post("/preview")
async def preview(body: PreviewRequest, admin: AdminAuth, db: DbSession) -> PreviewOut:
    """What a selection of asset groups would bring into a site, from the last export."""
    sets = await load_group_sets(db)
    matched = selected(sets, body.groups)
    others: dict[tuple[str, str], set[str]] = {}
    rows = await db.execute(
        select(Site.slug, Site.name, SiteRapid7Group.group_name).join(Site, Site.id == SiteRapid7Group.site_id)
    )
    for slug, name, group in rows:
        if slug != body.site:
            others.setdefault((slug, name), set()).add(group)
    overlaps = []
    for (slug, name), groups in sorted(others.items()):
        machines = sum(entry.machines for entry in matched if entry.groups & groups)
        if machines:
            overlaps.append(OverlapOut(slug=slug, name=name, machines=machines))
    return PreviewOut(
        machines=sum(entry.machines for entry in matched),
        machines_with_software=sum(entry.machines_with_software for entry in matched),
        overlaps=overlaps,
    )

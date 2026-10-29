"""Identity resolution: a site's review queue and mapping rules, and the product search for rules.

The queue is the worker's (refreshed after each matching); here it is read and
decided on. A rule applies to every entry of the site with that software name,
and takes effect with the next matching, which a change queues at once.

Members of a site's teams see the names their teams' software has and the CVEs
InsightVM finds on their teams' machines, and analysts among them decide about
those names; people with a role in the whole site see all of it, and analysts
and owners decide about every name.
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any, cast

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import ColumnElement, delete, func, or_, select, true
from sqlalchemy.dialects.postgresql import insert as pg_insert

from bgk_vuln_radar.api.deps import Auth, DbSession, SiteAccess, audit_context, site_access
from bgk_vuln_radar.auth.roles import ROLE_RANK
from bgk_vuln_radar.core import audit
from bgk_vuln_radar.identity.normalize import Name, canonical
from bgk_vuln_radar.identity.resolve import WATCH, split_key, watch_key
from bgk_vuln_radar.models import (
    AppUser,
    IdentityGap,
    IdentityReview,
    MappingRule,
    ProductName,
    Software,
    SoftwareTeam,
    VulnAffected,
)
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.schemas.identity import (
    GapOut,
    ProductOut,
    RuleCreate,
    RuleOut,
    UnmappedOut,
    UnmappedPage,
)
from bgk_vuln_radar.worker.app import defer_match

router = APIRouter(tags=["identity"])

Visitor = Annotated[SiteAccess, Depends(site_access("viewer", teams=True))]
Deciding = Annotated[SiteAccess, Depends(site_access("analyst", teams=True))]


def _sees(access: SiteAccess, column: Any) -> ColumnElement[bool]:
    """Rows of the caller's teams (an ``ARRAY(Uuid)`` column), or all for a whole-site role."""
    if access.whole_site:
        return true()
    return cast("ColumnElement[bool]", column.overlap(list(access.team_roles)))


def _decides(access: SiteAccess, teams: list[uuid.UUID]) -> bool:
    role = access.role_for(teams)
    return role is not None and ROLE_RANK[role] >= ROLE_RANK["analyst"]


@router.get("/api/sites/{slug}/identity/unmapped")
async def list_unmapped(
    access: Visitor,
    db: DbSession,
    q: Annotated[str, Query(max_length=100)] = "",
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> UnmappedPage:
    """Software names that name no known product, most installations first."""
    where = [IdentityReview.site_id == access.site.id, _sees(access, IdentityReview.teams)]
    if q.strip():
        pattern = f"%{q.strip()}%"
        where.append(
            or_(
                IdentityReview.shown_vendor.ilike(pattern),
                IdentityReview.shown_product.ilike(pattern),
                IdentityReview.product.ilike(pattern),
            )
        )
    total = await db.scalar(select(func.count()).select_from(IdentityReview).where(*where)) or 0
    rows = await db.scalars(
        select(IdentityReview)
        .where(*where)
        .order_by(IdentityReview.installations.desc(), IdentityReview.vendor, IdentityReview.product)
        .limit(limit)
        .offset(offset)
    )
    items = [
        UnmappedOut(
            vendor=row.vendor,
            product=row.product,
            shown_vendor=row.shown_vendor,
            shown_product=row.shown_product,
            entries=row.entries,
            installations=row.installations,
            can_decide=_decides(access, row.teams),
        )
        for row in rows
    ]
    return UnmappedPage(items=items, total=total)


@router.get("/api/sites/{slug}/identity/gaps")
async def list_gaps(access: Visitor, db: DbSession) -> list[GapOut]:
    """Products whose CVEs InsightVM finds on the site's machines while no software of the site maps to them."""
    rows = await db.scalars(
        select(IdentityGap)
        .where(IdentityGap.site_id == access.site.id, _sees(access, IdentityGap.teams))
        .order_by(IdentityGap.machines.desc(), IdentityGap.cves.desc(), IdentityGap.vendor, IdentityGap.product)
    )
    return [
        GapOut(
            vendor=row.vendor,
            product=row.product,
            shown_vendor=row.shown_vendor,
            shown_product=row.shown_product,
            keys=row.keys,
            cves=row.cves,
            machines=row.machines,
            examples=row.examples,
        )
        for row in rows
    ]


def _rule_out(rule: MappingRule, names: dict[uuid.UUID, str]) -> RuleOut:
    return RuleOut(
        id=rule.id,
        vendor=rule.vendor,
        product=rule.product,
        any_version=rule.any_version,
        action=rule.action,
        keys=rule.keys,
        shown_vendor=rule.shown_vendor,
        shown_product=rule.shown_product,
        created_by=names.get(rule.created_by) if rule.created_by else None,
        created_at=rule.created_at,
    )


async def _creators(db: DbSession, rules: list[MappingRule]) -> dict[uuid.UUID, str]:
    ids = {rule.created_by for rule in rules if rule.created_by}
    if not ids:
        return {}
    rows = await db.execute(select(AppUser.id, AppUser.display_name).where(AppUser.id.in_(ids)))
    return {user_id: name for user_id, name in rows}


@router.get("/api/sites/{slug}/identity/rules")
async def list_rules(access: Visitor, db: DbSession) -> list[RuleOut]:
    """The site's mapping rules; team members see those for their teams' software."""
    rules = list(
        await db.scalars(
            select(MappingRule)
            .where(MappingRule.site_id == access.site.id)
            .order_by(MappingRule.vendor, MappingRule.product, MappingRule.any_version)
        )
    )
    if not access.whole_site:
        owners = await _name_owners(db, access.site.id)
        rules = [rule for rule in rules if access.role_for(owners.get(_rule_name(rule), set()))]
    names = await _creators(db, rules)
    return [_rule_out(rule, names) for rule in rules]


def _rule_name(rule: MappingRule) -> tuple[str, str, bool]:
    return rule.vendor, rule.product, rule.any_version


async def _name_owners(db: DbSession, site_id: uuid.UUID) -> dict[tuple[str, str, bool], set[uuid.UUID]]:
    """Per software name of the site (as rules name it: full, or without its version), the teams owning it."""
    owners: dict[uuid.UUID, set[uuid.UUID]] = {}
    rows = await db.execute(
        select(SoftwareTeam.software_id, SoftwareTeam.team_id)
        .join(Software, Software.id == SoftwareTeam.software_id)
        .where(Software.site_id == site_id)
    )
    for software_id, team_id in rows:
        owners.setdefault(software_id, set()).add(team_id)
    found: dict[tuple[str, str, bool], set[uuid.UUID]] = {}
    names: dict[tuple[str, str], Name] = {}
    for software_id, vendor, product in await db.execute(
        select(Software.id, Software.vendor, Software.product).where(Software.site_id == site_id)
    ):
        name = names.get((vendor, product)) or names.setdefault((vendor, product), canonical(vendor, product))
        teams = owners.get(software_id, set())
        found.setdefault((name.vendor, name.product, False), set()).update(teams)
        found.setdefault((name.vendor, name.base, True), set()).update(teams)
    return found


async def _may_decide(db: DbSession, access: SiteAccess, name: tuple[str, str, bool]) -> bool:
    """An analyst or owner of the site, or an analyst of a team owning software with this name."""
    if access.role is not None and ROLE_RANK[access.role] >= ROLE_RANK["analyst"]:
        return True
    return _decides(access, sorted((await _name_owners(db, access.site.id)).get(name, set())))


def _stored_key(text: str) -> str:
    """A product name to watch for in its canonical form ("name:Citrix:Workspace Environment Management" →
    "name:citrix:workspace environment management"); lookup keys as they are."""
    key_type, key = split_key(text)
    if key_type != WATCH:
        return text
    vendor, _, product = key.partition(":")
    stored = watch_key(vendor, product)
    if stored is None:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, "a product name to watch needs a vendor and a product"
        )
    return stored


async def _check_keys(db: DbSession, keys: list[str]) -> None:
    """Every lookup key must name a product of the vulnerability data (a watched name need not, yet)."""
    for text in keys:
        key_type, key = split_key(text)
        if key_type == WATCH:
            continue
        known = select(ProductName.key).where(ProductName.key_type == key_type, ProductName.key == key).limit(1)
        if await db.scalar(known) is None:
            raw = select(VulnAffected.id).where(VulnAffected.key_type == key_type, VulnAffected.key == key).limit(1)
            if await db.scalar(raw) is None:
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"no product is known as {text!r}")


@router.post("/api/sites/{slug}/identity/rules", status_code=status.HTTP_201_CREATED)
async def create_rule(body: RuleCreate, request: Request, access: Deciding, db: DbSession) -> RuleOut:
    """Decide about a software name: it is these products, or it is to be ignored. Replaces an earlier rule."""
    name = canonical(body.vendor, body.product)
    product = name.base if body.any_version else name.product
    if not await _may_decide(db, access, (name.vendor, product, body.any_version)):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "needs the analyst role for a team that has this software")
    keys = sorted({_stored_key(key) for key in body.keys})
    await _check_keys(db, keys)
    values = {
        "action": body.action,
        "keys": keys,
        "shown_vendor": body.shown_vendor or body.vendor,
        "shown_product": body.shown_product or body.product,
        "created_by": access.auth.user.id,
        "created_at": utcnow(),
    }
    insert = pg_insert(MappingRule).values(
        id=uuid.uuid4(),
        site_id=access.site.id,
        vendor=name.vendor,
        product=product,
        any_version=body.any_version,
        **values,
    )
    rule_id = await db.scalar(
        insert.on_conflict_do_update(
            constraint="uq_mapping_rule_site_id_vendor_product_any_version", set_=values
        ).returning(MappingRule.id)
    )
    audit.record(
        db,
        "identity.rule",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="mapping_rule",
        target_id=rule_id,
        site_id=access.site.id,
        details={
            "vendor": name.vendor,
            "product": product,
            "any_version": body.any_version,
            "action": body.action,
            "keys": keys,
        },
    )
    await db.commit()
    rule = await db.get(MappingRule, rule_id, populate_existing=True)
    if rule is None:  # pragma: no cover - written above
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "rule not stored")
    await defer_match(request.app.state.jobs, access.site.id)
    return _rule_out(rule, {access.auth.user.id: access.auth.user.display_name})


@router.delete("/api/sites/{slug}/identity/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_rule(rule_id: uuid.UUID, request: Request, access: Deciding, db: DbSession) -> Response:
    rule = await db.scalar(select(MappingRule).where(MappingRule.id == rule_id, MappingRule.site_id == access.site.id))
    if rule is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such rule")
    if not await _may_decide(db, access, _rule_name(rule)):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "needs the analyst role for a team that has this software")
    audit.record(
        db,
        "identity.rule_delete",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="mapping_rule",
        target_id=rule.id,
        site_id=access.site.id,
        details={"vendor": rule.vendor, "product": rule.product, "action": rule.action, "keys": rule.keys},
    )
    await db.execute(delete(MappingRule).where(MappingRule.id == rule.id))
    await db.commit()
    await defer_match(request.app.state.jobs, access.site.id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/api/identity/products")
async def search_products(
    auth: Auth,
    db: DbSession,
    q: Annotated[str, Query(min_length=2, max_length=100)],
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> list[ProductOut]:
    """Products the vulnerability data names (vendor or product containing ``q``), most CVEs first."""
    words = canonical("", q).product.split() or [q.strip().lower()]
    where = [or_(ProductName.vendor.contains(word), ProductName.product.contains(word)) for word in words[:5]]
    grouped = (
        select(
            ProductName.vendor,
            ProductName.product,
            func.array_agg(func.concat(ProductName.key_type, ":", ProductName.key)).label("keys"),
            func.min(ProductName.shown_vendor).label("shown_vendor"),
            func.min(ProductName.shown_product).label("shown_product"),
            func.max(ProductName.cves).label("cves"),
        )
        .where(*where)
        .group_by(ProductName.vendor, ProductName.product)
        .order_by(func.max(ProductName.cves).desc(), ProductName.vendor, ProductName.product)
        .limit(limit)
    )
    return [
        ProductOut(
            vendor=row.vendor,
            product=row.product,
            shown_vendor=row.shown_vendor,
            shown_product=row.shown_product,
            keys=sorted(row.keys),
            cves=row.cves,
        )
        for row in await db.execute(grouped)
    ]

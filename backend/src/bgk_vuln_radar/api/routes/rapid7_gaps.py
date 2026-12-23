"""The CVEs InsightVM has no check for, over all sites, for admins: where only the radar warns.

The findings page shows them per site (filter Rapid7 "no check"), the lookup per
CVE. This is the whole picture: one row per CVE with the sites that have open
findings of it, the most urgent first, and the same as CSV for a coverage
request to Rapid7. A finding counts as on the findings page: open, InsightVM
names no check for its CVE and has not detected it at the site. The check is
per CVE, not per platform: a check for a distribution's package counts for the
application on Windows too, so the list understates what InsightVM misses. And
a row is not Rapid7's gap by itself: a wrong match of the radar shows up here
as well, which is where it gets noticed.
"""

from __future__ import annotations

import csv
import io
import uuid
from collections import defaultdict
from dataclasses import dataclass
from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import ColumnElement, case, false, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.api import rapid7_coverage
from bgk_vuln_radar.api.csv_cells import cell
from bgk_vuln_radar.api.deps import AdminAuth, AppSettings, DbSession, audit_context
from bgk_vuln_radar.core import audit
from bgk_vuln_radar.models import EpssScore, Finding, Site, Software, Vulnerability
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.models.finding import CONFIDENCES, OPEN_STATUSES
from bgk_vuln_radar.notify.report import LOCAL_TIME
from bgk_vuln_radar.schemas.findings import Confidence, Priority, Rapid7GapOut, Rapid7GapSiteOut, Rapid7GapsOut

router = APIRouter(prefix="/api/rapid7/gaps", tags=["rapid7"])

#: Names of software a row of the list shows; the export has them all (up to ``_EXPORT_SOFTWARE``).
MAX_SOFTWARE = 3
_EXPORT_SOFTWARE = 50
#: CVEs the export reads at a time.
_EXPORT_PAGE = 500
#: ``CONFIDENCES`` is ordered from the best: its index ranks a finding's.
_RANK = case(*((Finding.confidence == name, rank) for rank, name in enumerate(CONFIDENCES)), else_=len(CONFIDENCES))


@dataclass(frozen=True, slots=True)
class Gaps:
    """The findings a request asks for, and whether Rapid7's content is loaded at all."""

    where: tuple[ColumnElement[bool], ...]
    loaded: bool


async def gap_filters(
    admin: AdminAuth, db: DbSession, priority: Priority | None = None, confidence: Confidence | None = None
) -> Gaps:
    """The open findings without a check in the sites in use, narrowed like the findings list: to a
    priority, to a confidence. The rows count the findings that are left."""
    del admin
    loaded = await rapid7_coverage.content_loaded(db)
    conditions: list[ColumnElement[bool]] = [
        Finding.status.in_(OPEN_STATUSES),
        rapid7_coverage.no_check(None) if loaded else false(),
        Finding.site_id.in_(select(Site.id).where(Site.archived.is_(False))),
    ]
    if priority is not None:
        conditions.append(Finding.priority == priority)
    if confidence is not None:
        conditions.append(Finding.confidence == confidence)
    return Gaps(tuple(conditions), loaded)


Filtered = Annotated[Gaps, Depends(gap_filters)]


def software_name(vendor: str, product: str) -> str:
    """ "Ubiquiti UniFi OS"; the vendor once where the product's name starts with it ("Adobe Acrobat")."""
    vendor, product = vendor.strip(), product.strip()
    if not vendor or product.casefold().startswith(vendor.casefold()):
        return product or vendor
    return f"{vendor} {product}".strip()


async def _totals(db: AsyncSession, gaps: Gaps) -> tuple[int, int]:
    """How many CVEs, and how many findings of them."""
    row = (await db.execute(select(func.count(Finding.vuln_id.distinct()), func.count()).where(*gaps.where))).one()
    return row[0], row[1]


async def _rows(
    db: AsyncSession, gaps: Gaps, limit: int, offset: int, *, software: int = MAX_SOFTWARE
) -> list[Rapid7GapOut]:
    """A page of the CVEs: the most urgent first, in KEV before the rest, then by CVSS and the newest."""
    grouped = (
        select(
            Finding.vuln_id,
            func.min(Finding.priority).label("priority"),
            func.min(_RANK).label("confidence"),
            func.bool_or(Finding.in_kev).label("kev"),
        )
        .where(*gaps.where)
        .group_by(Finding.vuln_id)
        .subquery()
    )
    page = (
        await db.execute(
            select(grouped, Vulnerability, EpssScore.score)
            .join(Vulnerability, Vulnerability.id == grouped.c.vuln_id)
            .outerjoin(EpssScore, EpssScore.cve_id == grouped.c.vuln_id)
            .order_by(
                grouped.c.priority,
                grouped.c.kev.desc(),
                Vulnerability.cvss_score.desc().nulls_last(),
                Vulnerability.published_at.desc().nulls_last(),
                grouped.c.vuln_id,
            )
            .limit(limit)
            .offset(offset)
        )
    ).all()
    if not page:
        return []
    sites = {site.id: site for site in await db.scalars(select(Site).where(Site.archived.is_(False)))}
    # Per CVE: its findings by site, and by the software they are on.
    by_site: dict[str, dict[uuid.UUID, list[int]]] = defaultdict(lambda: defaultdict(lambda: [0, 0]))
    names: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    found = await db.execute(
        select(
            Finding.vuln_id,
            Finding.site_id,
            Finding.vendor,
            Finding.product,
            func.count(),
            func.coalesce(func.sum(Software.installations), 0),
        )
        .outerjoin(Software, Software.id == Finding.software_id)
        .where(*gaps.where, Finding.vuln_id.in_([row.vuln_id for row in page]))
        .group_by(Finding.vuln_id, Finding.site_id, Finding.vendor, Finding.product)
    )
    for vuln_id, site_id, vendor, product, findings, installations in found:
        counted = by_site[vuln_id][site_id]
        counted[0] += findings
        counted[1] += int(installations)
        names[vuln_id][software_name(vendor, product)] += findings
    items = []
    for row in page:
        vuln: Vulnerability = row.Vulnerability
        on = sorted(names[row.vuln_id].items(), key=lambda entry: (-entry[1], entry[0].casefold()))
        at = sorted(
            (
                Rapid7GapSiteOut(
                    site=sites[site_id].slug, name=sites[site_id].name, findings=findings, installations=installations
                )
                for site_id, (findings, installations) in by_site[row.vuln_id].items()
                if site_id in sites
            ),
            key=lambda site: site.name,
        )
        items.append(
            Rapid7GapOut(
                vuln_id=row.vuln_id,
                title=vuln.title,
                priority=row.priority,
                confidence=CONFIDENCES[row.confidence],
                kev=row.kev,
                cvss_score=vuln.cvss_score,
                cvss_severity=vuln.cvss_severity,
                epss=row.score,
                published=vuln.published_at,
                software=[name for name, _ in on[:software]],
                software_total=len(on),
                sites=at,
                findings=sum(site.findings for site in at),
                installations=sum(site.installations for site in at),
            )
        )
    return items


@router.get("")
async def gaps(
    db: DbSession,
    filtered: Filtered,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> Rapid7GapsOut:
    """The CVEs with open findings that InsightVM has no check for, over all sites; most urgent first."""
    total, findings = await _totals(db, filtered)
    return Rapid7GapsOut(
        loaded=filtered.loaded, total=total, findings=findings, items=await _rows(db, filtered, limit, offset)
    )


_EXPORT: tuple[str, ...] = (
    "CVE",
    "Priority",
    "KEV",
    "CVSS",
    "EPSS",
    "Published",
    "Days since",
    "Confidence",
    "Title",
    "Software",
    "Sites",
    "Findings",
    "Installations",
    "Link",
)


@router.get(
    "/export.csv",
    response_class=Response,
    responses={200: {"content": {"text/csv": {}}, "description": "The CVEs without a check as CSV"}},
)
async def export_gaps(
    admin: AdminAuth, db: DbSession, filtered: Filtered, request: Request, settings: AppSettings
) -> Response:
    """The same list as CSV for Excel in German (semicolons, decimal commas, UTF-8 with a byte order
    mark): a row per CVE with all its software and sites, and a link to its lookup."""
    total, _ = await _totals(db, filtered)
    today = utcnow().astimezone(LOCAL_TIME).date()
    buffer = io.StringIO()
    buffer.write("﻿")
    writer = csv.writer(buffer, delimiter=";", lineterminator="\r\n")
    writer.writerow(_EXPORT)
    for offset in range(0, total, _EXPORT_PAGE):
        for gap in await _rows(db, filtered, _EXPORT_PAGE, offset, software=_EXPORT_SOFTWARE):
            published = gap.published.astimezone(LOCAL_TIME).date() if gap.published else None
            values: tuple[object, ...] = (
                gap.vuln_id,
                gap.priority,
                gap.kev,
                gap.cvss_score,
                gap.epss,
                published,
                (today - published).days if published else None,
                gap.confidence,
                gap.title,
                ", ".join(gap.software),
                ", ".join(f"{site.name} ({site.findings})" for site in gap.sites),
                gap.findings,
                gap.installations,
                f"{settings.public_url}/lookup?{urlencode({'id': gap.vuln_id})}",
            )
            writer.writerow([cell(value) for value in values])
    audit.record(
        db,
        "rapid7.gaps_export",
        actor=admin.user,
        context=audit_context(request),
        details={"filters": dict(request.query_params), "cves": total},
    )
    await db.commit()
    return Response(
        buffer.getvalue().encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="no-rapid7-check-{today.isoformat()}.csv"'},
    )

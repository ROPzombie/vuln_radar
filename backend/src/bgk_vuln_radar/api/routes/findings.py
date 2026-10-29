"""A site's findings, and which of the caller's sites a vulnerability affects.

Findings are site data: members of the site's teams see the findings of the
software their teams own; people with a role in the whole site, and admins,
see all of them. Within a priority the list is sorted by exposure,
installations, EPSS and CVSS (docs/PLAN.md, section 6). The same findings by
software entry (``by-software``) say what an update would resolve: an outdated
Chrome has thousands of findings, one update fixes them all. A mail's link asks
for the news since its digest started (``news_since``). Triage gives findings a
status (``triage.py``); "open" is what is still to be dealt with, "settled" what
triage settled (mitigated, not affected, risk accepted). The radar is the
digest's view, live: the news of a window, by software entry.
"""

from __future__ import annotations

import csv
import io
import uuid
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Annotated, Any, Literal
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import AwareDatetime
from sqlalchemy import (
    Boolean,
    ColumnElement,
    Select,
    and_,
    case,
    cast,
    exists,
    false,
    func,
    literal,
    or_,
    select,
    update,
)
from sqlalchemy.dialects.postgresql import JSONB, JSONPATH

from bgk_vuln_radar import triage
from bgk_vuln_radar.api import rapid7_coverage
from bgk_vuln_radar.api.deps import AppSettings, Auth, DbSession, SiteAccess, audit_context, site_access
from bgk_vuln_radar.api.routes.advisories import visible_findings
from bgk_vuln_radar.api.routes.vulnerabilities import VulnId, resolve
from bgk_vuln_radar.auth.roles import ROLE_RANK
from bgk_vuln_radar.core import audit
from bgk_vuln_radar.matching.fixes import RAPID7_DETECTIONS, SCHEMES, first_fix, highest
from bgk_vuln_radar.matching.priority import EXPOSED
from bgk_vuln_radar.models import (
    EpssScore,
    EuvdEntry,
    Finding,
    FindingEvent,
    KevEntry,
    MsrcStatus,
    Site,
    SiteMatch,
    Software,
    SoftwareTeam,
    Team,
    Vulnerability,
)
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.models.finding import OPEN_STATUSES, SETTLED_STATUSES
from bgk_vuln_radar.models.inventory import SOFTWARE_EXPOSURES
from bgk_vuln_radar.notify.report import LOCAL_TIME, Item, by_software, gather
from bgk_vuln_radar.schemas.findings import (
    Confidence,
    EvidenceOut,
    FindingDetailOut,
    FindingOut,
    FindingPage,
    FindingSoftwareOut,
    FindingSummaryOut,
    Priority,
    RadarEntryOut,
    RadarFindingOut,
    RadarOut,
    RadarTeamOut,
    Rapid7CoverageOut,
    Rapid7State,
    SiteFindingOut,
    SoftwareGroupOut,
    SoftwareGroupPage,
    TriageIn,
    TriageOut,
)
from bgk_vuln_radar.schemas.inventory import SoftwareExposure, SoftwareTeamOut
from bgk_vuln_radar.sources.registry import CONNECTORS

router = APIRouter(tags=["findings"])

Visitor = Annotated[SiteAccess, Depends(site_access("viewer", teams=True))]
Analyst = Annotated[SiteAccess, Depends(site_access("analyst", teams=True))]
StatusFilter = Literal[
    "open",
    "settled",
    "resolved",
    "all",
    "new",
    "acknowledged",
    "in_progress",
    "mitigated",
    "not_affected",
    "risk_accepted",
]

_EXPOSURE_ORDER = case(
    (Software.exposure == "internet-facing", 0),
    (Software.exposure == "dmz", 1),
    (Software.exposure == "internal", 2),
    else_=3,
)
_IN_KEV = exists().where(KevEntry.cve_id == Finding.vuln_id)


def _owned_by(team_ids: list[uuid.UUID]) -> ColumnElement[bool]:
    return Finding.software_id.in_(select(SoftwareTeam.software_id).where(SoftwareTeam.team_id.in_(team_ids)))


def _visible_in(access: SiteAccess) -> ColumnElement[bool]:
    """The site's findings the caller may see."""
    condition = Finding.site_id == access.site.id
    if not access.whole_site:
        condition = and_(condition, _owned_by(list(access.team_roles)))
    return condition


def _listing(where: ColumnElement[bool]) -> Select[Any]:
    return (
        select(
            Finding,
            Vulnerability.title,
            func.left(Vulnerability.description, 240).label("excerpt"),
            Vulnerability.cvss_score,
            Vulnerability.cvss_severity,
            EpssScore.score.label("epss"),
            _IN_KEV.label("kev"),
            Software.exposure,
            Software.installations,
        )
        .join(Vulnerability, Vulnerability.id == Finding.vuln_id)
        .outerjoin(EpssScore, EpssScore.cve_id == Finding.vuln_id)
        .outerjoin(Software, Software.id == Finding.software_id)
        .where(where)
    )


#: Evidence that comes from no feed.
_TITLES = {RAPID7_DETECTIONS: "Rapid7 InsightVM"}


def _feed_title(feed: str) -> str:
    connector = CONNECTORS.get(feed)
    return connector.title if connector else _TITLES.get(feed, feed)


def _source(evidence: list[dict[str, Any]]) -> str | None:
    if not evidence:
        return None
    first = evidence[0]
    return ", ".join(part for part in (_feed_title(str(first.get("feed", ""))), first.get("advisory")) if part)


async def _teams(
    db: DbSession, software_ids: list[uuid.UUID], team_ids: list[uuid.UUID] | None
) -> dict[uuid.UUID, list[SoftwareTeamOut]]:
    """The teams owning each software entry; ``team_ids`` limits them (a team member sees only their own)."""
    owners: dict[uuid.UUID, list[SoftwareTeamOut]] = {}
    if not software_ids:
        return owners
    rows = (
        select(SoftwareTeam.software_id, Team.slug, Team.name, SoftwareTeam.installations)
        .join(Team, Team.id == SoftwareTeam.team_id)
        .where(SoftwareTeam.software_id.in_(software_ids))
    )
    if team_ids is not None:
        rows = rows.where(SoftwareTeam.team_id.in_(team_ids))
    for software_id, slug, name, installations in await db.execute(rows.order_by(Team.name)):
        owners.setdefault(software_id, []).append(SoftwareTeamOut(slug=slug, name=name, installations=installations))
    return owners


#: The first statement of a finding that names its fix (``matching/fixes.py``, ``first_fix``; a matching
#: stores them in that order): a distribution's or the vendor's (``fixed``) or a CVE record's or NVD's
#: interval (``interval.fixed``); InsightVM's detection names none.
_FIX_PATH = '$[*] ? (@.feed != "' + RAPID7_DETECTIONS + '" && (exists(@.fixed) || exists(@.interval.fixed)))'
_FIX_NAMED = func.jsonb_path_exists(Finding.evidence, cast(literal(_FIX_PATH), JSONPATH), type_=Boolean)
#: A distribution's statement decided it (``matching/fixes.py``, ``no_fix_yet``).
_DISTRO_PATH = "$[*] ? (" + " || ".join(f'@.feed == "{feed}"' for feed in SCHEMES) + ")"
_BY_DISTRO = func.jsonb_path_exists(Finding.evidence, cast(literal(_DISTRO_PATH), JSONPATH), type_=Boolean)


def _finding(
    row: Any, teams: dict[uuid.UUID, list[SoftwareTeamOut]], coverage: dict[str, Rapid7CoverageOut]
) -> dict[str, Any]:
    finding: Finding = row.Finding
    evidence = finding.evidence or []
    # Fix, source and note come from the statements; Rapid7's detection confirms them.
    statements = [item for item in evidence if item.get("feed") != RAPID7_DETECTIONS]
    return {
        "id": finding.id,
        "vuln_id": finding.vuln_id,
        "title": row.title or row.excerpt or None,
        "cvss_score": row.cvss_score,
        "cvss_severity": row.cvss_severity,
        "epss": row.epss,
        "kev": bool(row.kev),
        "priority": finding.priority,
        "priority_reason": finding.priority_reason,
        "verdict": finding.verdict,
        "confidence": finding.confidence,
        "status": finding.status,
        "status_reason": finding.status_reason,
        "triaged_by": finding.triaged_by,
        "triaged_at": finding.triaged_at,
        "review_by": finding.review_by,
        "is_baseline": finding.is_baseline,
        "first_seen": finding.first_seen,
        "resolved_at": finding.resolved_at,
        "fixed": fix.version if (fix := first_fix(statements)) is not None else None,
        "source": _source(statements),
        "note": next((str(item["note"]) for item in statements if item.get("note")), None),
        "confirmed_by": "rapid7" if len(statements) < len(evidence) else None,
        "rapid7": coverage[finding.vuln_id],
        "software": FindingSoftwareOut(
            id=finding.software_id,
            vendor=finding.vendor,
            product=finding.product,
            version=finding.version,
            platform=finding.platform,
            exposure=row.exposure,
            installations=row.installations,
            teams=teams.get(finding.software_id, []) if finding.software_id else [],
        ),
    }


async def _coverage(
    db: DbSession, site_id: uuid.UUID, cve_ids: set[str], team_ids: list[uuid.UUID] | None, *, loaded: bool
) -> dict[str, Rapid7CoverageOut]:
    content = await rapid7_coverage.content(db, cve_ids, loaded=loaded, max_checks=0)
    found = await rapid7_coverage.detections(db, site_id, cve_ids, team_ids)
    return {cve: rapid7_coverage.coverage(content[cve], found.get(cve)) for cve in cve_ids}


def _status_filter(choice: StatusFilter) -> ColumnElement[bool] | None:
    if choice == "open":
        return Finding.status.in_(OPEN_STATUSES)
    if choice == "settled":
        return Finding.status.in_(SETTLED_STATUSES)
    if choice == "all":
        return None
    return Finding.status == choice


@dataclass(frozen=True, slots=True)
class Filtered:
    """The findings a request asks for: which of the site's (``where``), seen by whom."""

    where: ColumnElement[bool]
    #: The caller's teams if they see the site through teams only, else None.
    team_ids: list[uuid.UUID] | None
    rapid7_loaded: bool


async def finding_filters(
    access: Visitor,
    db: DbSession,
    finding_status: Annotated[StatusFilter, Query(alias="status")] = "open",
    priority: Priority | None = None,
    confidence: Confidence | None = None,
    kev: bool | None = None,
    team: Annotated[str | None, Query(max_length=40)] = None,
    platform: Annotated[str | None, Query(max_length=200)] = None,
    exposure: SoftwareExposure | None = None,
    rapid7: Rapid7State | None = None,
    software: uuid.UUID | None = None,
    source: Annotated[str | None, Query(max_length=300, pattern=r"^ubuntu:[0-9.]+/(src|kernel):[^\s/]+$")] = None,
    fix: Literal["available", "none"] | None = None,
    news_since: AwareDatetime | None = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
) -> Filtered:
    """The filters of the findings list and of the findings by software."""
    team_ids = None if access.whole_site else list(access.team_roles)
    loaded = await rapid7_coverage.content_loaded(db)
    conditions: list[ColumnElement[bool]] = [_visible_in(access)]
    if (by_status := _status_filter(finding_status)) is not None:
        conditions.append(by_status)
    if priority is not None:
        conditions.append(Finding.priority == priority)
    if confidence is not None:
        conditions.append(Finding.confidence == confidence)
    if kev is not None:
        conditions.append(_IN_KEV if kev else ~_IN_KEV)
    if team is not None:
        team_row = await db.scalar(select(Team).where(Team.site_id == access.site.id, Team.slug == team))
        if team_row is None or not (access.whole_site or team_row.id in access.team_roles):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such team")
        conditions.append(_owned_by([team_row.id]))
    if platform is not None:
        conditions.append(Finding.platform == platform)
    if exposure is not None:
        conditions.append(Software.exposure == exposure)
    if rapid7 is not None:
        conditions.append(rapid7_coverage.state_filter(rapid7, team_ids, loaded=loaded))
    if software is not None:
        conditions.append(Finding.software_id == software)
    if source is not None:  # the binary packages of an Ubuntu source package, e.g. ubuntu:24.04/src:mariadb
        conditions.append(Finding.evidence.contains([{"key": source}]))
    if fix == "available":
        conditions.append(_FIX_NAMED)
    elif fix == "none":  # the distribution has none yet
        conditions.append(and_(~_FIX_NAMED, _BY_DISTRO))
    if news_since is not None:  # new, back again or raised since then
        news = select(FindingEvent.id).where(FindingEvent.finding_id == Finding.id, FindingEvent.at >= news_since)
        conditions.append(exists(news))
    if q:
        conditions.append(
            or_(
                Finding.vuln_id.icontains(q, autoescape=True),
                Finding.product.icontains(q, autoescape=True),
                Finding.vendor.icontains(q, autoescape=True),
            )
        )
    return Filtered(and_(*conditions), team_ids, loaded)


Filters = Annotated[Filtered, Depends(finding_filters)]


@router.get("/api/sites/{slug}/findings")
async def list_findings(
    access: Visitor,
    db: DbSession,
    filters: Filters,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> FindingPage:
    """The site's findings the caller may see, filtered; most urgent first."""
    where, team_ids, loaded = filters.where, filters.team_ids, filters.rapid7_loaded
    total = await db.scalar(
        select(func.count()).select_from(Finding).outerjoin(Software, Software.id == Finding.software_id).where(where)
    )
    rows = (await db.execute(_listing(where).order_by(*_urgent_first()).limit(limit).offset(offset))).all()
    teams = await _teams(db, [row.Finding.software_id for row in rows if row.Finding.software_id], team_ids)
    cves = {row.Finding.vuln_id for row in rows}
    coverage = await _coverage(db, access.site.id, cves, team_ids, loaded=loaded)
    items = [FindingOut.model_validate(_finding(row, teams, coverage)) for row in rows]
    return FindingPage(total=total or 0, items=items)


@router.get("/api/sites/{slug}/findings/by-software")
async def findings_by_software(
    db: DbSession,
    filters: Filters,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> SoftwareGroupPage:
    """The findings the filters select, by software entry: their counts, and the version that fixes them;
    the most urgent first, then the most findings."""
    where = and_(filters.where, Finding.software_id.is_not(None))
    p1, p2 = func.count().filter(Finding.priority == "P1"), func.count().filter(Finding.priority == "P2")
    groups = (
        select(
            Finding.software_id,
            func.count().label("findings"),
            p1.label("p1"),
            p2.label("p2"),
            func.count().filter(Finding.priority == "P3").label("p3"),
            func.count().filter(Finding.priority == "P4").label("p4"),
            func.count().filter(_IN_KEV).label("kev"),
            func.min(Finding.priority).label("priority"),
        )
        .select_from(Finding)
        .outerjoin(Software, Software.id == Finding.software_id)
        .where(where)
        .group_by(Finding.software_id)
    )
    total = await db.scalar(select(func.count()).select_from(groups.subquery()))
    rows = (
        await db.execute(
            groups.order_by(func.min(Finding.priority), p1.desc(), p2.desc(), func.count().desc(), Finding.software_id)
            .limit(limit)
            .offset(offset)
        )
    ).all()
    ids = [row.software_id for row in rows]
    entries = {s.id: s for s in await db.scalars(select(Software).where(Software.id.in_(ids)))} if ids else {}
    teams = await _teams(db, ids, filters.team_ids)

    # Each finding's first statement with a fix; then per entry its distinct fixes.
    item = func.jsonb_path_query_first(Finding.evidence, cast(literal(_FIX_PATH), JSONPATH), type_=JSONB)
    firsts = (
        select(Finding.software_id, item.label("item"))
        .select_from(Finding)
        .outerjoin(Software, Software.id == Finding.software_id)
        .where(where, Finding.software_id.in_(ids))
        .subquery()
    )
    named_fixes = select(
        firsts.c.software_id,
        func.coalesce(firsts.c.item["fixed"].astext, firsts.c.item["interval"]["fixed"].astext).label("fixed"),
        firsts.c.item["interval"]["scheme"].astext.label("scheme"),
        firsts.c.item["feed"].astext.label("feed"),
    ).subquery()
    fixes: dict[uuid.UUID, list[tuple[str, str]]] = {}
    named: dict[uuid.UUID, int] = {}
    if ids:
        columns = (named_fixes.c.software_id, named_fixes.c.fixed, named_fixes.c.scheme, named_fixes.c.feed)
        for software_id, version, scheme, feed, count in await db.execute(
            select(*columns, func.count()).where(named_fixes.c.fixed.is_not(None)).group_by(*columns)
        ):
            fixes.setdefault(software_id, []).append((version, scheme or SCHEMES.get(feed, "generic")))
            named[software_id] = named.get(software_id, 0) + count

    items = []
    for row in rows:
        entry = entries.get(row.software_id)
        if entry is None:  # removed meanwhile
            continue
        items.append(
            SoftwareGroupOut(
                software=FindingSoftwareOut(
                    id=entry.id,
                    vendor=entry.vendor,
                    product=entry.product,
                    version=entry.version,
                    platform=entry.platform,
                    exposure=entry.exposure,
                    installations=entry.installations,
                    teams=teams.get(entry.id, []),
                ),
                findings=row.findings,
                p1=row.p1,
                p2=row.p2,
                p3=row.p3,
                p4=row.p4,
                kev=row.kev,
                priority=row.priority,
                update_to=highest(fixes.get(entry.id, [])),
                without_fix=row.findings - named.get(entry.id, 0),
            )
        )
    return SoftwareGroupPage(total=total or 0, items=items)


@router.get("/api/sites/{slug}/findings/summary")
async def findings_summary(access: Visitor, db: DbSession) -> FindingSummaryOut:
    """Counts of the open findings the caller sees (neither settled by triage nor resolved)."""
    where = and_(_visible_in(access), Finding.status.in_(OPEN_STATUSES))
    team_ids = None if access.whole_site else list(access.team_roles)
    loaded = await rapid7_coverage.content_loaded(db)
    no_check = rapid7_coverage.no_check(team_ids) if loaded else false()
    counts = (
        await db.execute(
            select(
                func.count(),
                func.count().filter(Finding.priority == "P1"),
                func.count().filter(Finding.priority == "P2"),
                func.count().filter(Finding.priority == "P3"),
                func.count().filter(Finding.priority == "P4"),
                func.count().filter(_IN_KEV),
                func.count().filter(Finding.confidence == "confirmed"),
                func.count().filter(Finding.confidence == "probable"),
                func.count().filter(rapid7_coverage.detected(team_ids)),
                func.count().filter(no_check),
            ).where(where)
        )
    ).one()
    matched_at = await db.scalar(select(SiteMatch.matched_at).where(SiteMatch.site_id == access.site.id))
    keys = ("open", "p1", "p2", "p3", "p4", "kev", "confirmed", "probable", "detected", "no_check")
    return FindingSummaryOut(**dict(zip(keys, counts, strict=True)), matched_at=matched_at, rapid7_loaded=loaded)


#: The radar's windows in hours: a day, two, three, a week.
def _urgent_first() -> tuple[Any, ...]:
    """The order of the findings list and its export: priority, exposure, installations, EPSS, CVSS."""
    return (
        Finding.priority,
        _EXPOSURE_ORDER,
        Software.installations.desc().nulls_last(),
        EpssScore.score.desc().nulls_last(),
        Vulnerability.cvss_score.desc().nulls_last(),
        Finding.vuln_id.desc(),
        Finding.id,
    )


#: The most findings an export holds: narrower filters for more. Read in pages of so many.
MAX_EXPORT = 100_000
_EXPORT_PAGE = 2_000
#: What a spreadsheet would take for a formula in a cell (OWASP: CSV injection); titles are untrusted text.
_FORMULA = ("=", "+", "-", "@", "\t", "\r")


def _cell(value: object) -> str:
    """A cell for Excel in German: a decimal comma, German time, and no formula from the data."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        return f"{value:.4g}".replace(".", ",")
    if isinstance(value, datetime):
        return value.astimezone(LOCAL_TIME).strftime("%Y-%m-%d %H:%M")
    if isinstance(value, date):
        return value.isoformat()
    text = str(value)
    return "'" + text if text.startswith(_FORMULA) else text


#: The export's columns: a heading, and its value of a finding as the list gives it (``_finding``).
_EXPORT: tuple[tuple[str, Callable[[dict[str, Any]], object]], ...] = (
    ("Priority", lambda f: f["priority"]),
    ("Why", lambda f: f["priority_reason"]),
    ("CVE", lambda f: f["vuln_id"]),
    ("Title", lambda f: f["title"]),
    ("CVSS", lambda f: f["cvss_score"]),
    ("EPSS", lambda f: f["epss"]),
    ("KEV", lambda f: f["kev"]),
    ("Vendor", lambda f: f["software"].vendor),
    ("Product", lambda f: f["software"].product),
    ("Version", lambda f: f["software"].version.removeprefix("0:")),
    ("Platform", lambda f: f["software"].platform),
    ("Exposure", lambda f: f["software"].exposure),
    ("Installations", lambda f: f["software"].installations),
    ("Teams", lambda f: ", ".join(team.name for team in f["software"].teams)),
    ("Status", lambda f: f["status"]),
    ("Reason", lambda f: f["status_reason"]),
    ("Triaged by", lambda f: f["triaged_by"]),
    ("Triaged at", lambda f: f["triaged_at"]),
    ("Accepted until", lambda f: f["review_by"]),
    ("Confidence", lambda f: f["confidence"]),
    ("Fixed in", lambda f: (f["fixed"] or "").removeprefix("0:") or None),
    ("Source", lambda f: f["source"]),
    ("Note", lambda f: f["note"]),
    ("Rapid7", lambda f: f["rapid7"].state),
    ("Public exploits", lambda f: ", ".join(f["rapid7"].exploits)),
    ("First seen", lambda f: f["first_seen"]),
    ("Resolved", lambda f: f["resolved_at"]),
)


@router.get(
    "/api/sites/{slug}/findings/export.csv",
    response_class=Response,
    responses={200: {"content": {"text/csv": {}}, "description": "The findings as CSV"}},
)
async def export_findings(
    access: Visitor, db: DbSession, filters: Filters, request: Request, settings: AppSettings
) -> Response:
    """The findings the filters select, most urgent first, as CSV for Excel in German: semicolons, decimal
    commas, UTF-8 with a byte order mark; each with a link to it. At most ``MAX_EXPORT``."""
    where, team_ids, loaded = filters.where, filters.team_ids, filters.rapid7_loaded
    total = (
        await db.scalar(
            select(func.count())
            .select_from(Finding)
            .outerjoin(Software, Software.id == Finding.software_id)
            .where(where)
        )
        or 0
    )
    if total > MAX_EXPORT:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"{total} findings: narrow the filters to {MAX_EXPORT} at most"
        )
    buffer = io.StringIO()
    buffer.write("\ufeff")
    writer = csv.writer(buffer, delimiter=";", lineterminator="\r\n")
    writer.writerow([heading for heading, _ in _EXPORT] + ["Link"])
    ordered = _listing(where).order_by(*_urgent_first())
    for offset in range(0, total, _EXPORT_PAGE):
        rows = (await db.execute(ordered.limit(_EXPORT_PAGE).offset(offset))).all()
        teams = await _teams(db, [row.Finding.software_id for row in rows if row.Finding.software_id], team_ids)
        cves = {row.Finding.vuln_id for row in rows}
        coverage = await _coverage(db, access.site.id, cves, team_ids, loaded=loaded)
        for row in rows:
            finding = _finding(row, teams, coverage)
            query = urlencode({"site": access.site.slug, "finding": str(row.Finding.id)})
            writer.writerow(
                [_cell(value(finding)) for _, value in _EXPORT] + [f"{settings.public_url}/findings?{query}"]
            )
    audit.record(
        db,
        "findings.export",
        actor=access.auth.user,
        context=audit_context(request),
        target_type="site",
        target_id=access.site.id,
        site_id=access.site.id,
        details={"filters": dict(request.query_params), "findings": total},
    )
    await db.commit()
    day = utcnow().astimezone(LOCAL_TIME).date().isoformat()
    return Response(
        buffer.getvalue().encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="findings-{access.site.slug}-{day}.csv"'},
    )


RADAR_HOURS = (24, 48, 72, 168)
#: Software entries the radar lists at most, and findings per entry; the findings page has the rest.
_RADAR_ENTRIES = 200
_RADAR_FINDINGS = 50


@router.get("/api/sites/{slug}/radar")
async def radar(
    access: Visitor,
    db: DbSession,
    hours: int = 24,
    team: Annotated[str | None, Query(max_length=40)] = None,
) -> RadarOut:
    """The news of the last ``hours``, the digest's view live: findings new, back again, raised to P1 or P2, or
    open again after an accepted risk ran out, by software entry, the most urgent first. What triage settled
    is left out: it is no news to anyone."""
    if hours not in RADAR_HOURS:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "the radar shows 24, 48, 72 or 168 hours")
    until = utcnow()
    since = until - timedelta(hours=hours)
    visible = _visible_in(access)
    if team is not None:
        team_row = await db.scalar(select(Team).where(Team.site_id == access.site.id, Team.slug == team))
        if team_row is None or not (access.whole_site or team_row.id in access.team_roles):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such team")
        visible = and_(visible, _owned_by([team_row.id]))
    items, _ = await gather(db, access.site.id, visible, FindingEvent.at > since)
    news = by_software(items)
    team_ids = None if access.whole_site else list(access.team_roles)
    cves = {item.vuln_id for item in items}
    kev = set(await db.scalars(select(KevEntry.cve_id).where(KevEntry.cve_id.in_(cves)))) if cves else set()
    loaded = await rapid7_coverage.content_loaded(db)
    coverage = await _coverage(db, access.site.id, cves, team_ids, loaded=loaded) if cves else {}
    resolved = await db.scalar(
        select(func.count()).where(visible, Finding.status == "resolved", Finding.resolved_at > since)
    )
    software_ids = {item.software_id for item in items if item.software_id is not None}
    rows = await db.execute(select(Software.id, Software.exposure).where(Software.id.in_(software_ids)))
    exposure_of = {software_id: exposure for software_id, exposure in rows} if software_ids else {}
    shown = news[:_RADAR_ENTRIES]
    ids = [member for found in shown for member in found.members]
    entries = {entry.id: entry for entry in await db.scalars(select(Software).where(Software.id.in_(ids)))}
    teams = await _teams(db, ids, team_ids)

    def finding(item: Item) -> RadarFindingOut:
        return RadarFindingOut(
            id=item.finding_id,
            vuln_id=item.vuln_id,
            title=item.title,
            priority=item.priority,
            priority_reason=item.reason,
            kind=item.kind,
            previous=item.previous,
            at=item.at or until,
            kev=item.vuln_id in kev,
            exposed=exposed(item),
            no_fix=item.unfixed,
            exploit=exploit(item),
            rapid7=coverage[item.vuln_id].state if item.vuln_id in coverage else "unknown",
        )

    def exploit(item: Item) -> bool:
        return item.vuln_id in coverage and bool(coverage[item.vuln_id].exploits)

    def exposed(item: Item) -> bool:
        return item.software_id is not None and exposure_of.get(item.software_id) in EXPOSED

    counts = Counter(item.priority for item in items)
    out = []
    for found in shown:
        # Several packages of a source package: the most exposed, the most installations, all their teams.
        first, members = found.items[0], [entries[member] for member in found.members if member in entries]
        owners = {team.slug: team for member in found.members for team in teams.get(member, [])}
        out.append(
            RadarEntryOut(
                software=FindingSoftwareOut(
                    id=None if found.source else first.software_id,
                    vendor=first.vendor,
                    product=found.product,
                    version=first.version,
                    platform=first.platform,
                    exposure=min((m.exposure for m in members), key=SOFTWARE_EXPOSURES.index, default=None),
                    installations=max((m.installations for m in members), default=None),
                    teams=list(owners.values()),
                ),
                source=found.source or None,
                packages=found.packages,
                priority=found.priority,
                p1=found.counts["P1"],
                p2=found.counts["P2"],
                p3=found.counts["P3"],
                p4=found.counts["P4"],
                update_to=found.update_to,
                advisories=found.advisories,
                no_fix=found.no_fix,
                findings=[finding(item) for item in found.items[:_RADAR_FINDINGS]],
                more=max(len(found.items) - _RADAR_FINDINGS, 0),
            )
        )
    return RadarOut(
        since=since,
        until=until,
        p1=counts["P1"],
        p2=counts["P2"],
        p3=counts["P3"],
        p4=counts["P4"],
        kev=sum(1 for item in items if item.vuln_id in kev),
        exploit=sum(1 for item in items if exploit(item)),
        no_check=sum(1 for item in items if item.vuln_id in coverage and coverage[item.vuln_id].state == "no_check"),
        fix=sum(1 for item in items if item.kind == "fix"),
        detected=sum(1 for item in items if item.kind == "detected"),
        no_fix=sum(1 for item in items if item.unfixed),
        exposed=sum(1 for item in items if exposed(item)),
        rapid7_loaded=loaded,
        resolved=resolved or 0,
        entries=out,
        more=max(len(news) - _RADAR_ENTRIES, 0),
        teams=await _news_by_team(db, access, items),
    )


async def _news_by_team(db: DbSession, access: SiteAccess, items: list[Item]) -> list[RadarTeamOut]:
    """The news by the teams that own the software (each team counts a finding of software it shares), the most
    urgent first; the software no team owns last, for those who see the whole site."""
    owners = await _owners(db, {item.software_id for item in items if item.software_id})
    counts: dict[uuid.UUID | None, Counter[str]] = defaultdict(Counter)
    for item in items:
        owning: list[uuid.UUID | None] = list(owners.get(item.software_id, [])) if item.software_id else []
        for team_id in owning or [None]:
            counts[team_id][item.priority] += 1
    teams = await db.scalars(select(Team).where(Team.site_id == access.site.id))
    shown: list[tuple[str | None, str, Counter[str]]] = [
        (team.slug, team.name, counts[team.id])
        for team in teams
        if team.id in counts and (access.whole_site or team.id in access.team_roles)
    ]
    ranked = sorted(shown, key=lambda team: (-team[2]["P1"], -team[2]["P2"], -team[2].total(), team[1].lower()))
    if access.whole_site and None in counts:
        ranked.append((None, "no team", counts[None]))
    return [
        RadarTeamOut(slug=slug, name=name, p1=found["P1"], p2=found["P2"], p3=found["P3"], p4=found["P4"])
        for slug, name, found in ranked
    ]


@router.get("/api/sites/{slug}/findings/{finding_id}")
async def get_finding(access: Visitor, db: DbSession, finding_id: uuid.UUID) -> FindingDetailOut:
    """One finding with the statements that decided it."""
    row = (
        await db.execute(
            _listing(and_(_visible_in(access), Finding.id == finding_id)).add_columns(
                Vulnerability.description, Vulnerability.published_at, Vulnerability.attack_vector
            )
        )
    ).one_or_none()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such finding")
    software_id = row.Finding.software_id
    team_ids = None if access.whole_site else list(access.team_roles)
    teams = await _teams(db, [software_id] if software_id else [], team_ids)
    owners = (await _owners(db, [software_id] if software_id else [])).get(software_id, []) if software_id else []
    may_triage = row.Finding.status != "resolved" and _may_triage(access, owners)
    vuln_id = row.Finding.vuln_id
    loaded = await rapid7_coverage.content_loaded(db)
    content = (await rapid7_coverage.content(db, [vuln_id], loaded=loaded))[vuln_id]
    found = (await rapid7_coverage.detections(db, access.site.id, [vuln_id], team_ids)).get(vuln_id)
    coverage = {vuln_id: rapid7_coverage.coverage(content, found)}
    evidence = [
        EvidenceOut.model_validate(
            {
                **{k: v for k, v in item.items() if k in EvidenceOut.model_fields},
                "feed_title": _feed_title(str(item.get("feed", ""))),
            }
        )
        for item in row.Finding.evidence or []
    ]
    return FindingDetailOut.model_validate(
        {
            **_finding(row, teams, coverage),
            "description": row.description,
            "published_at": row.published_at,
            "attack_vector": row.attack_vector,
            "evidence": evidence,
            "rapid7_content": content,
            "euvd": await db.get(EuvdEntry, vuln_id),
            "msrc": await db.get(MsrcStatus, vuln_id),
            "may_triage": may_triage,
            "may_accept_risk": may_triage and access.role == "owner",
        }
    )


async def _owners(db: DbSession, software_ids: Iterable[uuid.UUID]) -> dict[uuid.UUID, list[uuid.UUID]]:
    """The teams that own each software entry."""
    owners: dict[uuid.UUID, list[uuid.UUID]] = defaultdict(list)
    if ids := list(software_ids):
        rows = select(SoftwareTeam.software_id, SoftwareTeam.team_id).where(SoftwareTeam.software_id.in_(ids))
        for software_id, team_id in await db.execute(rows):
            owners[software_id].append(team_id)
    return owners


def _may_triage(access: SiteAccess, teams: list[uuid.UUID]) -> bool:
    """An analyst for the software: of the whole site, or of a team that owns it."""
    role = access.role_for(teams)
    return role is not None and ROLE_RANK[role] >= ROLE_RANK["analyst"]


@router.post("/api/sites/{slug}/findings/triage")
async def triage_findings(access: Analyst, db: DbSession, request: Request, change: TriageIn) -> TriageOut:
    """Give findings a status (``triage.py``): those named, or all open ones of a software entry. Analysts for
    their teams' software, the site's analysts and owners for all of it; only the site's owners accept a risk."""
    now = utcnow()
    if (wrong := triage.problem(change.status, change.reason, change.review_by, triage.today(now))) is not None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, wrong)
    if change.status == "risk_accepted" and access.role != "owner":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "only the site's owners accept a risk")
    selected = [_visible_in(access), Finding.status != "resolved"]
    if change.software_id is not None:
        selected += [Finding.software_id == change.software_id, Finding.status.in_(OPEN_STATUSES)]
    else:
        selected.append(Finding.id.in_(change.finding_ids))
    rows = (
        await db.execute(
            select(Finding.id, Finding.software_id, Finding.status, Finding.status_reason, Finding.review_by)
            .where(*selected)
            .with_for_update()
        )
    ).all()
    owners = await _owners(db, {row.software_id for row in rows if row.software_id})
    allowed = [row for row in rows if _may_triage(access, owners.get(row.software_id, []) if row.software_id else [])]
    reason = (change.reason or "").strip() or None
    wanted = (change.status, reason, change.review_by)
    changed = [row.id for row in allowed if (row.status, row.status_reason, row.review_by) != wanted]
    if changed:
        triaged = {"triaged_by": access.auth.user.display_name, "triaged_at": now}
        await db.execute(
            update(Finding)
            .where(Finding.id.in_(changed))
            .values(status=change.status, status_reason=reason, review_by=change.review_by, **triaged)
        )
        audit.record(
            db,
            "finding.triage",
            actor=access.auth.user,
            context=audit_context(request),
            target_type="software" if change.software_id is not None else "finding",
            target_id=change.software_id or (changed[0] if len(changed) == 1 else None),
            site_id=access.site.id,
            details={
                "status": change.status,
                "reason": reason,
                "review_by": change.review_by.isoformat() if change.review_by else None,
                "findings": [str(finding_id) for finding_id in changed],
            },
        )
        await db.commit()
    requested = len(rows) if change.software_id is not None else len(set(change.finding_ids))
    return TriageOut(changed=len(changed), unchanged=len(allowed) - len(changed), refused=requested - len(allowed))


@router.get("/api/vulnerabilities/{vuln_id}/findings")
async def vulnerability_findings(auth: Auth, db: DbSession, vuln_id: VulnId) -> list[SiteFindingOut]:
    """Does it affect us? The caller's findings of this vulnerability (a CVE, or its EUVD ID), in every site they
    may see."""
    cve = await resolve(db, vuln_id)
    sites = (await db.execute(select(Site.id, Site.slug, Site.name).where(Site.archived.is_(False)))).all()
    names = {site_id: (slug, name) for site_id, slug, name in sites}
    rows = (
        await db.execute(
            _listing(and_(Finding.vuln_id == cve, visible_findings(auth, list(names))))
            .add_columns(Finding.site_id)
            .order_by(Finding.status == "resolved", Finding.priority, Finding.product, Finding.version)
            .limit(500)
        )
    ).all()
    owners: dict[uuid.UUID, list[SoftwareTeamOut]] = {}
    coverage: dict[uuid.UUID, dict[str, Rapid7CoverageOut]] = {}
    loaded = await rapid7_coverage.content_loaded(db)
    for site_id in {row.site_id for row in rows}:
        team_ids = None if auth.role_in(site_id) is not None else list(auth.teams_in(site_id))
        site_rows = [row.Finding.software_id for row in rows if row.site_id == site_id and row.Finding.software_id]
        owners.update(await _teams(db, site_rows, team_ids))
        coverage[site_id] = await _coverage(db, site_id, {cve}, team_ids, loaded=loaded)
    return [
        SiteFindingOut.model_validate(
            {
                **_finding(row, owners, coverage[row.site_id]),
                "site_slug": names[row.site_id][0],
                "site_name": names[row.site_id][1],
            }
        )
        for row in rows
    ]

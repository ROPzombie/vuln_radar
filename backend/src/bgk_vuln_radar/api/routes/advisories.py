"""Lookup of an advisory by its ID: BSI CERT-Bund's WID advisories (``WID-SEC-W-2026-1437``).

An advisory names several CVEs, so it is not one vulnerability: the lookup
answers with the advisory itself (title, rating, the products it names, a link
to BSI's portal) and its CVEs, each with the caller's open findings of it, the
"does it affect us?" of a BSI mail. What BSI wrote is read from the stored
advisory (``raw_record``); the CVEs' own data from the vulnerability tables.
"""

from __future__ import annotations

import re
import uuid
from collections import Counter
from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, status
from sqlalchemy import ColumnElement, and_, false, func, or_, select

from bgk_vuln_radar.api.deps import Auth, DbSession
from bgk_vuln_radar.models import Finding, KevEntry, RawRecord, Site, SoftwareTeam, VulnAffected, Vulnerability
from bgk_vuln_radar.models.finding import OPEN_STATUSES
from bgk_vuln_radar.normalize.cve5 import parse_datetime
from bgk_vuln_radar.schemas.vulnerabilities import AdvisoryCveOut, AdvisoryOut, AdvisoryProductOut
from bgk_vuln_radar.sources.bsi_wid import FEED as WID_FEED

router = APIRouter(prefix="/api/advisories", tags=["vulnerabilities"])

#: As the CSAF documents name them, or as BSI's portal does (without the "W").
_WID = re.compile(r"^WID-SEC-(?:W-)?(\d{4})-(\d{1,6})$", re.IGNORECASE)
AdvisoryId = Annotated[str, Path(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$")]
PORTAL = "https://wid.cert-bund.de/portal/wid/securityadvisory?name="


def wid_id(value: str) -> str | None:
    """``WID-SEC-W-2026-1437`` for either form of the ID; None for other IDs."""
    match = _WID.match(value.strip())
    return f"WID-SEC-W-{match.group(1)}-{match.group(2)}" if match else None


def portal_url(wid: str) -> str:
    """BSI's page of the advisory (its portal drops the "W")."""
    return PORTAL + wid.replace("WID-SEC-W-", "WID-SEC-", 1)


def visible_findings(auth: Auth, sites: list[uuid.UUID]) -> ColumnElement[bool]:
    """The findings the caller may see in ``sites``: whole sites they have a role in, their teams' software
    elsewhere (as the lookup of a CVE answers "does it affect us?")."""
    visible: list[ColumnElement[bool]] = []
    for site_id in sites:
        if auth.role_in(site_id) is not None:
            visible.append(Finding.site_id == site_id)
        elif teams := auth.teams_in(site_id):
            owned = select(SoftwareTeam.software_id).where(SoftwareTeam.team_id.in_(list(teams)))
            visible.append(and_(Finding.site_id == site_id, Finding.software_id.in_(owned)))
    return or_(*visible) if visible else false()


@router.get("/{advisory_id}")
async def get_advisory(auth: Auth, db: DbSession, advisory_id: AdvisoryId) -> AdvisoryOut:
    """A BSI WID advisory by ID, with its CVEs and the caller's open findings of each."""
    wid = wid_id(advisory_id)
    record = await db.get(RawRecord, (WID_FEED, wid)) if wid else None
    if wid is None or record is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such advisory")
    payload = record.payload if isinstance(record.payload, dict) else {}
    cve_ids = sorted({str(cve).upper() for cve in payload.get("cves") or [] if isinstance(cve, str)})
    vulns = {v.id: v for v in await db.scalars(select(Vulnerability).where(Vulnerability.id.in_(cve_ids)))}
    kev = set(await db.scalars(select(KevEntry.cve_id).where(KevEntry.cve_id.in_(cve_ids))))
    sites = list(await db.scalars(select(Site.id).where(Site.archived.is_(False))))
    counted = await db.execute(
        select(Finding.vuln_id, func.count())
        .where(Finding.vuln_id.in_(cve_ids), Finding.status.in_(OPEN_STATUSES), visible_findings(auth, sites))
        .group_by(Finding.vuln_id)
    )
    open_findings = Counter({cve: count for cve, count in counted})
    named = await db.execute(
        select(VulnAffected.vendor, VulnAffected.product)
        .where(VulnAffected.feed == WID_FEED, VulnAffected.advisory == wid)
        .distinct()
        .order_by(VulnAffected.vendor, VulnAffected.product)
    )
    return AdvisoryOut(
        id=wid,
        source="BSI CERT-Bund (WID)",
        title=str(payload.get("title") or ""),
        summary=str(payload.get("summary") or ""),
        severity=str(payload.get("severity") or "") or None,
        published=parse_datetime(payload.get("published")),
        updated=record.modified_at,
        link=portal_url(wid),
        products=[AdvisoryProductOut(vendor=vendor or "", product=product or "") for vendor, product in named],
        cves=[
            AdvisoryCveOut(
                id=cve,
                title=(vulns[cve].title if cve in vulns else None),
                cvss_score=(vulns[cve].cvss_score if cve in vulns else None),
                cvss_severity=(vulns[cve].cvss_severity if cve in vulns else None),
                kev=cve in kev,
                open_findings=open_findings.get(cve, 0),
            )
            for cve in cve_ids
        ],
    )

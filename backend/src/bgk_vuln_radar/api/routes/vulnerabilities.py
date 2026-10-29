"""Vulnerability lookup: everything the feeds say about one vulnerability.

Vulnerability data is public and shared by all sites, so any signed-in user may
read it. Whether it affects a site's software is the findings' business
(site data, behind ``site_access``), not this route's.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, status
from sqlalchemy import func, select

from bgk_vuln_radar.api import rapid7_coverage
from bgk_vuln_radar.api.deps import Auth, DbSession
from bgk_vuln_radar.models import EpssScore, EuvdEntry, KevEntry, MsrcStatus, VulnAffected, Vulnerability, VulnMetric
from bgk_vuln_radar.normalize.nvd import FEED as NVD_FEED
from bgk_vuln_radar.schemas.vulnerabilities import (
    AffectedOut,
    CvssOut,
    EpssOut,
    EuvdOut,
    KevOut,
    MetricOut,
    MsrcOut,
    ReferenceOut,
    SsvcOut,
    VulnerabilityOut,
)

router = APIRouter(prefix="/api/vulnerabilities", tags=["vulnerabilities"])

MAX_AFFECTED = 500
VulnId = Annotated[str, Path(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$")]


async def resolve(db: DbSession, vuln_id: str) -> str:
    """The CVE an ID names: itself, or the CVE of an EUVD ID (``EUVD-2026-107265``)."""
    key = vuln_id.upper()
    if key.startswith("EUVD-"):
        cve = await db.scalar(select(EuvdEntry.cve_id).where(EuvdEntry.euvd_id == key).limit(1))
        return cve or key
    return key


@router.get("/{vuln_id}")
async def get_vulnerability(auth: Auth, db: DbSession, vuln_id: VulnId) -> VulnerabilityOut:
    """One vulnerability by ID (``CVE-2024-3400``, or its EUVD ID), merged from every feed."""
    del auth  # signed in is enough
    key = await resolve(db, vuln_id)
    vuln = await db.get(Vulnerability, key)
    if vuln is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such vulnerability")
    metrics = await db.scalars(
        select(VulnMetric).where(VulnMetric.vuln_id == key).order_by(VulnMetric.provider, VulnMetric.version.desc())
    )
    # The CVE record's and the distributions' entries first, then NVD's (hundreds for log4j).
    affected = await db.scalars(
        select(VulnAffected)
        .where(VulnAffected.vuln_id == key)
        .order_by(VulnAffected.feed == NVD_FEED, VulnAffected.id)
        .limit(MAX_AFFECTED)
    )
    affected_total = await db.scalar(select(func.count()).where(VulnAffected.vuln_id == key)) or 0
    kev = await db.get(KevEntry, key)
    euvd = await db.get(EuvdEntry, key)
    msrc = await db.get(MsrcStatus, key)
    epss = await db.get(EpssScore, key)
    cvss = None
    if vuln.cvss_score is not None and vuln.cvss_version and vuln.cvss_provider:
        cvss = CvssOut(
            score=vuln.cvss_score,
            version=vuln.cvss_version,
            vector=vuln.cvss_vector,
            severity=vuln.cvss_severity,
            provider=vuln.cvss_provider,
        )
    ssvc = None
    if vuln.ssvc_exploitation or vuln.ssvc_automatable or vuln.ssvc_technical_impact:
        ssvc = SsvcOut(
            exploitation=vuln.ssvc_exploitation,
            automatable=vuln.ssvc_automatable,
            technical_impact=vuln.ssvc_technical_impact,
        )
    return VulnerabilityOut(
        id=vuln.id,
        state=vuln.state,
        assigner=vuln.assigner,
        title=vuln.title,
        description=vuln.description,
        published_at=vuln.published_at,
        updated_at=vuln.updated_at,
        cwes=vuln.cwes,
        references=[ReferenceOut.model_validate(r) for r in vuln.references],
        cvss=cvss,
        attack_vector=vuln.attack_vector,
        ssvc=ssvc,
        nvd_status=vuln.nvd_status,
        metrics=[MetricOut.model_validate(m) for m in metrics],
        affected=[AffectedOut.model_validate(a) for a in affected],
        affected_total=affected_total,
        kev=KevOut.model_validate(kev) if kev else None,
        euvd=EuvdOut.model_validate(euvd) if euvd else None,
        msrc=MsrcOut.model_validate(msrc) if msrc else None,
        epss=EpssOut.model_validate(epss) if epss else None,
        rapid7=(await rapid7_coverage.content(db, [key], loaded=await rapid7_coverage.content_loaded(db)))[key],
    )

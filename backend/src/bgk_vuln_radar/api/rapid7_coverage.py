"""What Rapid7 knows of a CVE, for the findings and the lookup (docs/PLAN.md, section 5).

InsightVM's content is global vulnerability data: which checks name the CVE,
since when, and the public exploits Rapid7 knows (a check's exploits are the
CVE's where the check names it alone: an advisory of several CVEs does not say
whose they are); Metasploit's own metadata, Exploit-DB's own list (which says
what each entry does and whether OffSec verified it) and ProjectDiscovery's
Nuclei templates add theirs. Detections are site data:
people with a role in the whole site see the site's counts, team members only
their own teams' (``team_ids``).
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Collection
from datetime import date, datetime
from typing import Any

from sqlalchemy import ColumnElement, and_, exists, false, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from bgk_vuln_radar.models import (
    ExploitdbEntry,
    ExploitdbEntryCve,
    Finding,
    MetasploitModule,
    MetasploitModuleCve,
    NucleiTemplate,
    Rapid7Detection,
    Rapid7DetectionTeam,
    Rapid7Post,
    Rapid7PostCve,
    Rapid7Vulnerability,
    Rapid7VulnerabilityCve,
    SourceState,
)
from bgk_vuln_radar.schemas.findings import Rapid7CoverageOut, Rapid7State
from bgk_vuln_radar.schemas.vulnerabilities import ExploitOut, Rapid7CheckOut, Rapid7ContentOut, Rapid7PostOut
from bgk_vuln_radar.sources.rapid7_content import FEED

MAX_CHECKS = 50
#: Stored on the finding by the matching (migration 0024), as is the site-level detection; lookups
#: per row made the summary of a large site slow.
_CHECKED = Finding.rapid7_checks.is_(True)


async def content_loaded(db: AsyncSession) -> bool:
    """Whether Rapid7's content has been normalised at least once."""
    through = await db.scalar(select(SourceState.normalized_through).where(SourceState.name == FEED))
    return through is not None


def detected(team_ids: list[uuid.UUID] | None) -> ColumnElement[bool]:
    """Whether InsightVM found the finding's CVE: on the site's machines, or on those of ``team_ids``."""
    if team_ids is None:
        return Finding.detected.is_(True)
    return exists().where(
        Rapid7DetectionTeam.site_id == Finding.site_id,
        Rapid7DetectionTeam.cve_id == Finding.vuln_id,
        Rapid7DetectionTeam.team_id.in_(team_ids),
    )


def no_check(team_ids: list[uuid.UUID] | None) -> ColumnElement[bool]:
    return and_(~_CHECKED, ~detected(team_ids))


def state_filter(state: Rapid7State, team_ids: list[uuid.UUID] | None, *, loaded: bool) -> ColumnElement[bool]:
    found = detected(team_ids)
    if state == "detected":
        return found
    if state == "unknown":
        return false() if loaded else ~found
    if not loaded:
        return false()
    return and_(_CHECKED, ~found) if state == "check" else no_check(team_ids)


async def content(
    db: AsyncSession, cve_ids: Collection[str], *, loaded: bool, max_checks: int = MAX_CHECKS
) -> dict[str, Rapid7ContentOut]:
    """InsightVM's checks and exploits per CVE; every CVE asked for gets an entry."""
    checks: dict[str, list[Any]] = defaultdict(list)
    if cve_ids:
        other = aliased(Rapid7VulnerabilityCve)
        named = select(func.count()).where(other.rapid7_id == Rapid7Vulnerability.id).scalar_subquery()
        rows = await db.execute(
            select(
                Rapid7VulnerabilityCve.cve_id,
                Rapid7Vulnerability.id,
                Rapid7Vulnerability.title,
                Rapid7Vulnerability.severity,
                Rapid7Vulnerability.added,
                Rapid7Vulnerability.categories,
                Rapid7Vulnerability.exploits,
                named.label("named"),
            )
            .join(Rapid7Vulnerability, Rapid7Vulnerability.id == Rapid7VulnerabilityCve.rapid7_id)
            .where(Rapid7VulnerabilityCve.cve_id.in_(list(cve_ids)))
            .order_by(Rapid7Vulnerability.added.asc().nulls_last(), Rapid7Vulnerability.id)
        )
        for row in rows:
            checks[row.cve_id].append(row)
    modules = await _modules(db, cve_ids)
    entries = await _entries(db, cve_ids)
    templates = await _templates(db, cve_ids)
    posts = await _posts(db, cve_ids)
    result: dict[str, Rapid7ContentOut] = {}
    for cve in cve_ids:
        found = checks.get(cve, [])
        exploits: dict[tuple[str, str], ExploitOut] = {}
        for check in found:
            for item in check.exploits if check.named == 1 else []:
                exploit = ExploitOut.model_validate(item)
                exploits.setdefault((exploit.source, exploit.id), exploit)
        for module in modules.get(cve, []):
            known = exploits.get(("metasploit", module.fullname))
            extra = {"module_type": module.type, "check": module.check}
            exploits[("metasploit", module.fullname)] = (
                known.model_copy(update=extra)
                if known is not None
                else ExploitOut(
                    source="metasploit",
                    id=module.fullname,
                    name=module.name,
                    rank=RANKS.get(module.rank, str(module.rank)),
                    skill_level="",
                    **extra,
                )
            )
        for entry in entries.get(cve, []):
            known = exploits.get(("exploitdb", str(entry.id)))
            extra = {"exploit_type": entry.type, "verified": entry.verified}
            exploits[("exploitdb", str(entry.id))] = (
                known.model_copy(update=extra)
                if known is not None
                else ExploitOut(
                    source="exploitdb", id=str(entry.id), name=entry.title, rank="", skill_level="", **extra
                )
            )
        if (template := templates.get(cve)) is not None:
            exploits[("nuclei", cve)] = ExploitOut(
                source="nuclei",
                id=template.path,
                name=template.name,
                rank="",
                skill_level="",
                severity=template.severity,
            )
        added = [check.added for check in found if check.added is not None]
        result[cve] = Rapid7ContentOut(
            check_added=min(added) if added else None,
            checks_total=len(found),
            checks=[Rapid7CheckOut.model_validate(check, from_attributes=True) for check in found[:max_checks]],
            exploits=sorted(exploits.values(), key=lambda e: (e.source != "metasploit", e.name)),
            posts=posts.get(cve, []),
            loaded=loaded,
        )
    return result


#: Metasploit's ranks by number, as Rapid7's content names them.
RANKS = {600: "excellent", 500: "great", 400: "good", 300: "normal", 200: "average", 100: "low", 0: "manual"}


async def _modules(db: AsyncSession, cve_ids: Collection[str]) -> dict[str, list[Any]]:
    """The Metasploit modules that name each CVE, from the framework's metadata."""
    found: dict[str, list[Any]] = defaultdict(list)
    if cve_ids:
        rows = await db.execute(
            select(MetasploitModuleCve.cve_id, MetasploitModule)
            .join(MetasploitModule, MetasploitModule.fullname == MetasploitModuleCve.module)
            .where(MetasploitModuleCve.cve_id.in_(list(cve_ids)))
            .order_by(MetasploitModule.rank.desc(), MetasploitModule.fullname)
        )
        for cve, module in rows:
            found[cve].append(module)
    return found


async def _entries(db: AsyncSession, cve_ids: Collection[str]) -> dict[str, list[ExploitdbEntry]]:
    """Exploit-DB's entries that name each CVE, from its own list; the verified ones first."""
    found: dict[str, list[ExploitdbEntry]] = defaultdict(list)
    if cve_ids:
        rows = await db.execute(
            select(ExploitdbEntryCve.cve_id, ExploitdbEntry)
            .join(ExploitdbEntry, ExploitdbEntry.id == ExploitdbEntryCve.exploit_id)
            .where(ExploitdbEntryCve.cve_id.in_(list(cve_ids)))
            .order_by(ExploitdbEntry.verified.desc(), ExploitdbEntry.id)
        )
        for cve, entry in rows:
            found[cve].append(entry)
    return found


async def _templates(db: AsyncSession, cve_ids: Collection[str]) -> dict[str, NucleiTemplate]:
    """ProjectDiscovery's Nuclei template of each CVE that has one."""
    if not cve_ids:
        return {}
    rows = await db.scalars(select(NucleiTemplate).where(NucleiTemplate.cve_id.in_(list(cve_ids))))
    return {template.cve_id: template for template in rows}


async def _posts(db: AsyncSession, cve_ids: Collection[str]) -> dict[str, list[Rapid7PostOut]]:
    """Rapid7's posts that name each CVE, newest first."""
    found: dict[str, list[Rapid7PostOut]] = defaultdict(list)
    if cve_ids:
        rows = await db.execute(
            select(Rapid7PostCve.cve_id, Rapid7Post)
            .join(Rapid7Post, Rapid7Post.guid == Rapid7PostCve.guid)
            .where(Rapid7PostCve.cve_id.in_(list(cve_ids)))
            .order_by(Rapid7Post.published.desc().nulls_last(), Rapid7Post.guid)
        )
        for cve, post in rows:
            found[cve].append(Rapid7PostOut.model_validate(post))
    return found


async def detections(
    db: AsyncSession, site_id: uuid.UUID, cve_ids: Collection[str], team_ids: list[uuid.UUID] | None
) -> dict[str, tuple[int, datetime | None]]:
    """Machines and first-found time per CVE: of the site, or of ``team_ids`` (their sum)."""
    if not cve_ids:
        return {}
    if team_ids is None:
        query = select(Rapid7Detection.cve_id, Rapid7Detection.machines, Rapid7Detection.first_found).where(
            Rapid7Detection.site_id == site_id, Rapid7Detection.cve_id.in_(list(cve_ids))
        )
    else:
        query = (
            select(
                Rapid7DetectionTeam.cve_id,
                func.sum(Rapid7DetectionTeam.machines),
                func.min(Rapid7DetectionTeam.first_found),
            )
            .where(
                Rapid7DetectionTeam.site_id == site_id,
                Rapid7DetectionTeam.cve_id.in_(list(cve_ids)),
                Rapid7DetectionTeam.team_id.in_(team_ids),
            )
            .group_by(Rapid7DetectionTeam.cve_id)
        )
    return {cve: (int(machines), first_found) for cve, machines, first_found in await db.execute(query)}


def coverage(content: Rapid7ContentOut, found: tuple[int, datetime | None] | None) -> Rapid7CoverageOut:
    state: Rapid7State
    if found is not None:
        state = "detected"
    elif not content.loaded:
        state = "unknown"
    else:
        state = "check" if content.checks_total else "no_check"
    check_added: date | None = content.check_added
    return Rapid7CoverageOut(
        state=state,
        check_added=check_added,
        machines=found[0] if found else None,
        first_found=found[1] if found else None,
        # As the priority counts them: a post module needs a session first.
        exploits=sorted(
            {exploit.source for exploit in content.exploits if exploit.module_type != "post"},
            key=lambda s: s != "metasploit",
        ),
    )

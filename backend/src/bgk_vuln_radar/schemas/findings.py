"""Finding bodies: a vulnerability that affects a site's software, and why."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Annotated, Literal

from pydantic import Field, StringConstraints, model_validator

from bgk_vuln_radar.schemas.common import RequestModel, ResponseModel
from bgk_vuln_radar.schemas.inventory import SoftwareExposure, SoftwareTeamOut
from bgk_vuln_radar.schemas.vulnerabilities import EuvdOut, MsrcOut, Rapid7ContentOut

Priority = Literal["P1", "P2", "P3", "P4"]
Confidence = Literal["confirmed", "probable", "possible"]
#: ``detected``: InsightVM found it; ``check``: InsightVM can detect it; ``no_check``: not yet;
#: ``unknown``: Rapid7's content is not loaded yet.
Rapid7State = Literal["detected", "check", "no_check", "unknown"]
FindingStatus = Literal["new", "acknowledged", "in_progress", "mitigated", "not_affected", "risk_accepted", "resolved"]
#: What triage may set (``triage.py``); ``resolved`` is the matcher's.
TriageStatus = Literal["new", "acknowledged", "in_progress", "mitigated", "not_affected", "risk_accepted"]


class FindingSoftwareOut(ResponseModel):
    #: None once the entry is gone (its finding is resolved then), and for the packages of a source package.
    id: uuid.UUID | None
    vendor: str
    product: str
    version: str
    platform: str
    exposure: SoftwareExposure | None
    installations: int | None
    #: Teams that own it (for team members: their own teams only).
    teams: list[SoftwareTeamOut]


class Rapid7CoverageOut(ResponseModel):
    """What Rapid7 knows of the finding's vulnerability (docs/PLAN.md, section 5)."""

    state: Rapid7State
    #: When Rapid7 added its first check.
    check_added: date | None
    #: Machines InsightVM found it on: of the caller's teams, or of the site for site-wide roles.
    machines: int | None
    first_found: datetime | None
    #: Sources of public exploits Rapid7 knows: ``metasploit``, ``exploitdb``.
    exploits: list[str]


class FindingOut(ResponseModel):
    id: uuid.UUID
    vuln_id: str
    #: The vulnerability's title, else the start of its description. Untrusted text.
    title: str | None
    cvss_score: float | None
    cvss_severity: str | None
    epss: float | None
    kev: bool
    priority: Priority
    #: The rule that set the priority, e.g. "in CISA KEV".
    priority_reason: str
    #: ``affected``: the version is in an affected range; ``unknown``: it cannot be told.
    verdict: Literal["affected", "unknown"]
    confidence: Confidence
    status: FindingStatus
    status_reason: str | None
    #: Who gave it its status in triage, and when.
    triaged_by: str | None
    triaged_at: datetime | None
    #: The last day of an accepted risk.
    review_by: date | None
    #: Found by the first matching of the site's software: listed, never alerted.
    is_baseline: bool
    first_seen: datetime
    resolved_at: datetime | None
    #: The version that fixes it, if a statement names one.
    fixed: str | None
    #: Where the decisive statement comes from, e.g. "Ubuntu (OVAL), USN-6859-1".
    source: str | None
    #: What the decisive statement adds, e.g. "might be affected; no fix yet".
    note: str | None
    #: ``rapid7``: InsightVM finds it on the machines of the teams that own the software.
    confirmed_by: Literal["rapid7"] | None
    rapid7: Rapid7CoverageOut
    software: FindingSoftwareOut


class FindingPage(ResponseModel):
    total: int
    items: list[FindingOut]


class SoftwareGroupOut(ResponseModel):
    """A software entry with its findings: what updating it would resolve."""

    software: FindingSoftwareOut
    findings: int
    p1: int
    p2: int
    p3: int
    p4: int
    kev: int
    #: The most urgent of them.
    priority: Priority
    #: The highest version that fixes one of them: updating to it resolves all that name a fix.
    update_to: str | None
    #: Findings that name no fixed version (none yet, or only the last affected one).
    without_fix: int


class SoftwareGroupPage(ResponseModel):
    #: Software entries with findings that match the filters.
    total: int
    items: list[SoftwareGroupOut]


class EvidenceOut(ResponseModel):
    """One statement that decided the finding."""

    feed: str
    feed_title: str
    #: The key the software was looked up by, e.g. ``ubuntu:22.04/src:openssh``.
    key: str
    origin: str | None = None
    verdict: Literal["affected", "not_affected", "unknown"]
    #: The installed version as compared (a kernel's ABI, ``0:5.15.0-161``).
    installed: str | None = None
    fixed: str | None = None
    #: The CVE record's interval that contains the version.
    interval: dict[str, str] | None = None
    advisory: str | None = None
    severity: str | None = None
    note: str | None = None
    #: How the software was identified, where not by its own name: a mapping rule of the site,
    #: the radar's alias list, or its name without the version.
    via: Literal["rule", "alias", "base"] | None = None


class FindingDetailOut(FindingOut):
    #: Untrusted text.
    description: str
    published_at: datetime | None
    attack_vector: str | None
    evidence: list[EvidenceOut]
    rapid7_content: Rapid7ContentOut
    euvd: EuvdOut | None
    msrc: MsrcOut | None = None
    #: Whether the caller may give it a status (an analyst for its software), and accept its risk (an owner).
    may_triage: bool
    may_accept_risk: bool


#: What changed: ``new``, ``reopened`` (back again), ``raised`` (from ``previous``), ``review`` (an accepted
#: risk ran out), ``fix`` (a fix is named now), ``detected`` (InsightVM detects it now).
EventKind = Literal["new", "reopened", "raised", "review", "fix", "detected"]


class RadarFindingOut(ResponseModel):
    """A finding with news in the radar's window: what changed, and when."""

    id: uuid.UUID
    vuln_id: str
    #: Untrusted text.
    title: str
    priority: Priority
    priority_reason: str
    kind: EventKind
    previous: Priority | None
    at: datetime
    kev: bool
    #: A public exploit is known: Metasploit, Exploit-DB or Nuclei.
    exploit: bool
    #: On internet-facing or DMZ software.
    exposed: bool
    #: The distribution has no fix for it yet.
    no_fix: bool
    rapid7: Rapid7State


class RadarTeamOut(ResponseModel):
    """A team's share of the news: findings of the software it owns (one of several teams' counts for each)."""

    #: None: software no team owns.
    slug: str | None
    name: str
    p1: int
    p2: int
    p3: int
    p4: int


class RadarEntryOut(ResponseModel):
    """A software entry with news: its findings, the most urgent first. The binary packages of one Ubuntu
    source package are one entry, with one finding per vulnerability (its most urgent)."""

    software: FindingSoftwareOut
    #: The source package's key (``ubuntu:24.04/src:mariadb``) where the entry is several of its packages.
    source: str | None = None
    #: The software entries it covers.
    packages: int = 1
    priority: Priority
    p1: int
    p2: int
    p3: int
    p4: int
    #: The highest fix of these findings, where one is named, and the advisories naming it.
    update_to: str | None
    advisories: list[str]
    #: The distribution has no fix for any of them yet.
    no_fix: bool
    findings: list[RadarFindingOut]
    #: Vulnerabilities beyond those listed (the findings page has them).
    more: int


class RadarOut(ResponseModel):
    """The news of a window: findings new, back again, raised, or open again; by software entry."""

    since: datetime
    until: datetime
    p1: int
    p2: int
    p3: int
    p4: int
    #: News about CVEs in CISA KEV, with a public exploit, and that InsightVM cannot detect yet (no Rapid7 check
    #: names them).
    kev: int
    exploit: int
    no_check: int
    #: Findings whose latest news is a fix named now, or InsightVM detecting them now.
    fix: int
    detected: int
    #: News of findings the distribution has no fix for yet, and of internet-facing or DMZ software.
    no_fix: int
    exposed: int
    rapid7_loaded: bool
    #: Findings resolved in the window.
    resolved: int
    entries: list[RadarEntryOut]
    #: Software entries beyond those listed.
    more: int
    #: The news by team, for those who see the whole site: the teams' and the software no team owns.
    teams: list[RadarTeamOut]


class TriageIn(RequestModel):
    """A status for findings: those named, or all open ones of a software entry (``triage.py``)."""

    status: TriageStatus
    #: Why; needed for not affected and risk accepted.
    reason: Annotated[str, StringConstraints(max_length=1000)] | None = None
    #: The last day of an accepted risk, at most six months ahead; with risk accepted only.
    review_by: date | None = None
    finding_ids: list[uuid.UUID] = Field(default_factory=list, max_length=500)
    software_id: uuid.UUID | None = None

    @model_validator(mode="after")
    def _one_kind_of_selection(self) -> TriageIn:
        if bool(self.finding_ids) == (self.software_id is not None):
            raise ValueError("name either findings or a software entry")
        return self


class TriageOut(ResponseModel):
    #: Findings that got the status (or a new reason or review date).
    changed: int
    #: Findings that had it already.
    unchanged: int
    #: Findings the caller may not triage (another team's software), or resolved meanwhile.
    refused: int


class SiteFindingOut(FindingOut):
    """A finding of one of the caller's sites (the "does it affect us?" answer)."""

    site_slug: str
    site_name: str


class FindingSummaryOut(ResponseModel):
    """What the caller sees of the site's open findings."""

    open: int
    p1: int
    p2: int
    p3: int
    p4: int
    kev: int
    confirmed: int
    probable: int
    #: Found by InsightVM (on the caller's teams' machines, or the site's).
    detected: int
    #: Not detectable by InsightVM yet: where the radar's early warning matters most.
    no_check: int
    #: Whether Rapid7's content is loaded; until then ``no_check`` is 0.
    rapid7_loaded: bool
    #: The last matching of the site's software, if any.
    matched_at: datetime | None


class Rapid7GapSiteOut(ResponseModel):
    """A site's open findings of a CVE that InsightVM has no check for."""

    site: str
    name: str
    findings: int
    installations: int


class Rapid7GapOut(ResponseModel):
    """A CVE with open findings that InsightVM has no check for, over all sites (admins)."""

    vuln_id: str
    title: str | None
    #: The most urgent of its findings, and the best confidence among them.
    priority: Priority
    confidence: Confidence
    kev: bool
    cvss_score: float | None
    cvss_severity: str | None
    epss: float | None
    published: datetime | None
    #: The software it was found on ("Ubiquiti UniFi OS"), the most findings first: at most a few names,
    #: and how many there are.
    software: list[str]
    software_total: int
    sites: list[Rapid7GapSiteOut]
    findings: int
    installations: int


class Rapid7GapsOut(ResponseModel):
    #: Whether Rapid7's content is loaded: until then nothing is known to lack a check.
    loaded: bool
    #: CVEs in all, and their findings.
    total: int
    findings: int
    items: list[Rapid7GapOut]

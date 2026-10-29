"""Vulnerability lookup bodies."""

from __future__ import annotations

from datetime import date, datetime
from typing import Literal

from pydantic import Field

from bgk_vuln_radar.schemas.common import ResponseModel


class CvssOut(ResponseModel):
    score: float
    version: str
    vector: str | None
    severity: str | None
    #: ``cna``, ``adp:<short name>`` or ``nvd``.
    provider: str


class SsvcOut(ResponseModel):
    exploitation: str | None
    automatable: str | None
    technical_impact: str | None


class ReferenceOut(ResponseModel):
    url: str
    name: str | None = None
    tags: list[str] = Field(default_factory=list)


class MetricOut(ResponseModel):
    provider: str
    version: str
    score: float
    severity: str | None
    vector: str | None


class VersionInterval(ResponseModel):
    """Versions with one status: ``exact``, or between the bounds (a missing bound is open)."""

    status: str
    scheme: str
    exact: str | None = None
    introduced: str | None = None
    introduced_after: str | None = None
    fixed: str | None = None
    last_affected: str | None = None


class AffectedOut(ResponseModel):
    origin: str
    key_type: str
    key: str
    vendor: str | None
    product: str | None
    package_name: str | None
    collection_url: str | None
    platforms: list[str]
    default_status: str | None
    ranges: list[VersionInterval]
    quality: str
    note: str | None


class KevOut(ResponseModel):
    name: str
    date_added: date | None
    due_date: date | None
    known_ransomware: bool
    required_action: str
    notes: str


class EuvdOut(ResponseModel):
    """The CVE in ENISA's EU Vulnerability Database."""

    #: ``EUVD-2026-107265``.
    euvd_id: str
    #: Since when ENISA lists it as exploited.
    exploited_since: date | None


class MsrcOut(ResponseModel):
    """Microsoft's exploit status of one of its CVEs (the Security Update Guide)."""

    exploited: bool
    publicly_disclosed: bool
    #: "Exploitation Detected", "Exploitation More Likely", "Exploitation Less Likely", "Exploitation Unlikely".
    exploitability: str
    #: The monthly document, "2026-Oct".
    month: str


class EpssOut(ResponseModel):
    score: float
    percentile: float
    scored_on: date | None
    previous_score: float | None
    previous_scored_on: date | None


class Rapid7CheckOut(ResponseModel):
    """An InsightVM vulnerability definition that names the CVE: what its checks detect."""

    id: str
    #: Rapid7's text: render as plain text.
    title: str
    severity: str
    #: From then on InsightVM can detect it.
    added: date | None
    categories: list[str]


class ExploitOut(ResponseModel):
    """A public exploit: a Metasploit module (from Rapid7's content or the framework's metadata), an
    Exploit-DB entry (from Rapid7's content or Exploit-DB's own list), or a Nuclei template (ProjectDiscovery's)."""

    source: Literal["metasploit", "exploitdb", "nuclei"]
    #: The module path (``exploit/multi/http/...``), the Exploit-DB number, or the template's file in
    #: ProjectDiscovery's repository (``http/cves/2021/CVE-2021-44228.yaml``).
    id: str
    #: Rapid7's or Metasploit's text: render as plain text.
    name: str
    rank: str
    skill_level: str
    #: Metasploit's module type (``exploit``, ``auxiliary``, ``post``), where the framework's metadata names it.
    module_type: str = ""
    #: The module can check a target without exploiting it (from the framework's metadata).
    check: bool | None = None
    #: A Nuclei template's severity (``critical``, ``high``, ...).
    severity: str = ""
    #: An Exploit-DB entry's type (``webapps``, ``remote``, ``local``, ``dos``, ``hardware``), from Exploit-DB's own
    #: list; one of type ``dos`` only crashes the service and raises no priority.
    exploit_type: str = ""
    #: Whether OffSec's team verified an Exploit-DB entry; None where only Rapid7's content names it.
    verified: bool | None = None


class Rapid7PostOut(ResponseModel):
    """A post of Rapid7's blog on the vulnerability: an Emergent Threat Response, or Rapid7's own disclosure."""

    #: Rapid7's text: render as plain text.
    title: str
    #: On www.rapid7.com over HTTPS, or empty.
    link: str
    published: datetime | None
    kind: Literal["etr", "disclosure"]


class Rapid7ContentOut(ResponseModel):
    """What Rapid7 knows of the vulnerability: InsightVM's checks, public exploits, Rapid7's posts
    (global data, the same for every site)."""

    #: When Rapid7 added its first check; None: InsightVM cannot detect it (yet).
    check_added: date | None
    #: All checks; ``checks`` holds the first 50, earliest first.
    checks_total: int
    checks: list[Rapid7CheckOut]
    exploits: list[ExploitOut]
    posts: list[Rapid7PostOut]
    #: Whether the radar has Rapid7's content at all (its feed's first load may still run).
    loaded: bool


class VulnerabilityOut(ResponseModel):
    id: str
    state: str
    assigner: str | None
    title: str | None
    #: Untrusted text from the CNA: render as plain text.
    description: str
    published_at: datetime | None
    updated_at: datetime | None
    cwes: list[str]
    references: list[ReferenceOut]
    cvss: CvssOut | None
    attack_vector: str | None
    ssvc: SsvcOut | None
    #: NVD's status (``Analyzed``, ``Awaiting Analysis``, ``Deferred``, ...); None until NVD's feed delivered it.
    nvd_status: str | None
    metrics: list[MetricOut]
    affected: list[AffectedOut]
    #: All affected entries; ``affected`` holds at most the first 500.
    affected_total: int
    kev: KevOut | None
    euvd: EuvdOut | None
    msrc: MsrcOut | None
    epss: EpssOut | None
    rapid7: Rapid7ContentOut


class AdvisoryProductOut(ResponseModel):
    """A product an advisory names with a version range."""

    vendor: str
    product: str


class AdvisoryCveOut(ResponseModel):
    """A CVE an advisory names, with the caller's open findings of it ("does it affect us?")."""

    id: str
    title: str | None
    cvss_score: float | None
    cvss_severity: str | None
    kev: bool
    open_findings: int


class AdvisoryOut(ResponseModel):
    """A BSI WID advisory (``WID-SEC-W-2026-1437``): what BSI wrote, its CVEs and products, and its page."""

    id: str
    source: str
    #: BSI's German title and summary: render as plain text.
    title: str
    summary: str
    #: ``low``, ``medium``, ``high``, ``critical``, or None.
    severity: str | None
    published: datetime | None
    updated: datetime | None
    #: The advisory on BSI's portal.
    link: str
    products: list[AdvisoryProductOut]
    cves: list[AdvisoryCveOut]

"""Matching a site's software against the vulnerability data, and keeping its findings.

One run looks at all software of one site, a batch of it at a time (``_batches``): each batch is
looked up, decided, written and committed before the next is read. What a matching holds in memory
is one batch, bounded by ``_BATCH_WEIGHT``, whatever the site's size (until 2026-12-09 it held the
whole site: 4 GiB for one of 450,000 findings, which killed the worker). For each batch:

1. **Keys.** A distro package is looked up only under its distribution's
   advisories for the machine's release: Ubuntu by its source package (from the
   release's catalogue), an RPM by its name, an Ubuntu kernel image by the
   kernel it belongs to. Without a known release ("Ubuntu Linux"), every
   release with data is tried and matches are only probable. Distro packages
   of distributions without data (Debian for now) are not matched at all:
   upstream ranges would be wrong for them. Other software is looked up by its
   normalised vendor and product; the OS of a Linux machine is not (its
   packages tell, a fingerprint cannot). Windows itself is looked up under
   Microsoft's name for its release and compared as its build line
   (``matching/windows.py``).
   A kernel is matched once, by its image (Ubuntu's ``linux-image-*``, the
   RPM distributions' ``kernel-core``), not again by every package built from
   it (modules, tools, headers, ``python3-perf``). And of a site's installed
   versions of one kernel, only the newest: older ones are mostly left over
   after updates, and whether a machine still runs one is the scanner's
   question (Rapid7). Each one would bring several thousand findings.
   Other software is identified by ``identity/resolve.py``: the site's
   mapping rules, the radar's alias list, then the products the CVE records
   name under the same canonical name. A statement limited to other systems
   (Office for Mac, Chrome on Android) does not apply (``matching/systems.py``).
   NVD's own statements, and those an ADP adds to a CVE record (CISA's
   Vulnrichment), decide only where they bound the versions (a fix, a last
   affected or an exact version), or rule the installed one out: both list the
   products of old CVEs without versions ("all", "-", "*"), which would make
   today's Edge and PowerPoint 365 affected by CVEs of 2007 and 2017, and
   Chrome 156 by one of 2023 that Chrome 116 fixed. BSI's WID advisories
   likewise (``sources/bsi_wid.py``): a product they name without a version
   says nothing about one.
2. **Verdicts** per software and vulnerability (``matching/verdicts.py``);
   "not affected" makes no finding. All advisories that name a CVE for one
   package count together as alternative builds of the fix: a later rebuild
   for a newer minor release does not undo the fix of the installed one. A
   CVE that the distribution rates low or negligible and has no fix for makes
   no finding either, unless it is in KEV: thousands of them would bury the
   others, and a fix or a higher rating brings them in. On a Windows build
   line, only CVEs of the last 60 days or new in KEV make findings: whether a
   machine has the monthly update is Rapid7's question. The same holds for
   other Microsoft software whose verdict stays open because Microsoft names no
   fixed build ("https://aka.ms/OfficeSecurityReleases"). And for the browsers
   (``matching/browsers.py``), whatever the verdict: an outdated browser is
   affected by every CVE since its build, in each of its versions on the site,
   and one update resolves them all. Once InsightVM has
   had a check for such a CVE for a week before the site's last import and
   finds it on none of the machines, that is the answer (decided 2026-10-27:
   it found none of 354 such findings). A CVE that its vendor fixed in its own
   service ("no customer action is needed": Cisco's Webex) makes no finding
   where no version decides it.
3. **Priority** from KEV, public exploits, EPSS, CVSS, SSVC and exposure
   (``matching/priority.py``). A CVE that InsightVM finds on the machines of
   the teams that own the software (of the site, for software no team owns)
   is confirmed by Rapid7; the evidence names Rapid7's checks.
4. **Findings** are written only where something changed: new ones, changed
   facts, findings that apply again (reopened), and findings that no longer
   apply (resolved, with the reason). Of a finding that exists, a matching
   writes only what it decides: triage stays as it is. The first matching of a site's software
   is its baseline: its findings are listed, never alerted. So are new findings
   that only feeds new since the site's last matching decided: a feed's first
   load (one an update added, or one the network blocked until now) brings
   records of years, not news; a normalisation of all of a feed's records (an
   update improved its normaliser) brings corrections, from the update on. And so are the new
   findings of software someone added or changed by hand or with a list since
   the last matching began: whoever did it knows the software is there; or that
   the Rapid7 import moved to another exposure after admins chose the asset
   groups' exposures anew (a raise by that exposure alone is no news either).
5. **News** for the digest and the P1 mails (``notify/``): a new finding that is
   not baseline, a finding that applies again, and one raised to P1 or P2 by
   news about its vulnerability: new in KEV, a new exploit or post, EPSS; a
   score only while the CVE is new. A raise by a feed's first load is none. A
   fix named now for a finding without one is news too; one InsightVM detects
   now is news for the radar, not for the mails. A
   raise of a finding whose risk was accepted ends the acceptance (``triage.py``).
"""

from __future__ import annotations

import re
import time
import uuid
from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import CursorResult, case, exists, func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import aliased

from bgk_vuln_radar.core import memory
from bgk_vuln_radar.core.bulk import copy_rows, table_of, update_rows, upsert_rows
from bgk_vuln_radar.identity.normalize import canonical_vendor
from bgk_vuln_radar.identity.resolve import IDENTITY_VERSION, VIA, Resolver, identified_by_name
from bgk_vuln_radar.inventory.noise import filtered
from bgk_vuln_radar.matching.browsers import BROWSER_OUT_OF_WINDOW, is_browser
from bgk_vuln_radar.matching.distros import (
    BY_ID,
    distro_of,
    kernel_release,
    release_key,
    split_kernel_release,
)
from bgk_vuln_radar.matching.fixes import RAPID7_DETECTIONS, authority, first_fix
from bgk_vuln_radar.matching.priority import EXPLOIT_MODULES, EXPLOITS, Facts, assess
from bgk_vuln_radar.matching.systems import applies, families, family_of
from bgk_vuln_radar.matching.verdicts import (
    AFFECTED,
    NOT_AFFECTED,
    UNKNOWN,
    Outcome,
    Statement,
    combine,
    evaluate,
    evaluate_distro,
)
from bgk_vuln_radar.matching.versions import compare_rpm
from bgk_vuln_radar.matching.windows import OUT_OF_WINDOW, WINDOW, WindowsRelease, windows_release
from bgk_vuln_radar.models import (
    DistroKernel,
    DistroPackage,
    EpssScore,
    EuvdEntry,
    ExploitdbEntry,
    ExploitdbEntryCve,
    Finding,
    FindingEvent,
    KernelAffected,
    KevEntry,
    MetasploitModule,
    MetasploitModuleCve,
    MsrcStatus,
    NucleiTemplate,
    Rapid7Detection,
    Rapid7DetectionTeam,
    Rapid7Post,
    Rapid7PostCve,
    Rapid7Vulnerability,
    Rapid7VulnerabilityCve,
    Site,
    SiteMatch,
    Software,
    SoftwareTeam,
    SourceState,
    VulnAffected,
    Vulnerability,
)
from bgk_vuln_radar.models.base import new_id, utcnow
from bgk_vuln_radar.normalize.keys import vp_key
from bgk_vuln_radar.normalize.nvd import FEED as NVD_FEED
from bgk_vuln_radar.normalize.oval import UBUNTU_FEED, UNFIXED_NOTE
from bgk_vuln_radar.normalize.runner import normalizer_version
from bgk_vuln_radar.sources.bsi_wid import FEED as WID_FEED

log = structlog.get_logger(__name__)

#: The feed of each distribution's advisories.
DISTRO_FEEDS = {"ubuntu": UBUNTU_FEED, "oracle": "oracle_oval", "almalinux": "almalinux_oval"}
_CHUNK = 5000
_MAX_EVIDENCE = 10
#: What a batch of a site's software may weigh (``_weights``): the affected-product rows under its entries'
#: keys, each of which may become a match, and the findings its entries have. Measured 2026-12-09 on a site
#: of 525,000 findings: the worker holds 0.3 GiB with it, where it held 2.9 GiB with the whole site.
_BATCH_WEIGHT = 20_000
#: Entries of a batch at most, however light: their IDs go into one query.
_BATCH_ENTRIES = 2_000
#: Vulnerabilities a matching remembers from batch to batch (``_Known``) before it starts afresh.
_KNOWN_LIMIT = 200_000
#: Why a finding resolves when its software entry is gone.
REMOVED = "software removed"
#: Kernels of particular hardware, which share version and flavour with the distribution's kernel
#: (``linux-riscv`` runs as ``5.15.0-<abi>-generic`` too); the distribution's kernel is meant.
_HARDWARE_KERNEL = re.compile(r"riscv|arm64|raspi|starfive|allwinner|xilinx|bluefield|nvidia")
#: Distro ratings that, without a fix, make no finding.
_MINOR = frozenset({"low", "negligible"})
#: An RPM kernel and its family: ``kernel-uek-core`` is the image of ``kernel-uek``.
_RPM_KERNEL = re.compile(r"^(kernel(?:-uek|-rt)?)(-core)?$")
#: Packages built from an RPM kernel, matched through the kernel itself.
_RPM_KERNEL_PART = re.compile(r"^(?:kernel(?:-uek|-rt)?-.+|python3-perf|perf|bpftool|rtla|rv|libperf)$")
#: Why the findings of software resolve when a mapping rule of the site ignores its name ...
IGNORED = "ignored by the site's mapping rule"
#: ... or when the radar's list calls it a part of other software (Python's "pip Bootstrap") ...
EXCLUDED = "a part of other software, which is matched itself"
#: ... or when another entry of the same product and version keeps the findings ...
DUPLICATE = "the same product and version as another entry of the site, which has the findings"
#: ... or when the site's noise filter leaves its kind out (Microsoft Store apps, say).
FILTERED = "left out by the site's noise filter"
#: Why a finding of other Microsoft software resolves when its CVE leaves the window ...
MICROSOFT_OUT_OF_WINDOW = "Microsoft names no fixed build: its CVEs count for 60 days; Rapid7 checks the updates"
#: ... or, on a Windows build line too, when InsightVM checks for the CVE and finds it on none of the machines.
CHECKED_BY_RAPID7 = "InsightVM checks it and finds it on none of these machines"
#: How long before the site's last Rapid7 import InsightVM must have had a check for its silence to count: a week
#: of scans.
CHECK_SETTLED = timedelta(days=7)
#: Why a probable finding resolves when the vendor fixed the CVE in its own service (Cisco's Webex, Microsoft's
#: cloud): there is nothing to install.
FIXED_IN_SERVICE = "the vendor fixed it in its service; no customer action is needed"
#: How the records say so: Cisco "no customer action is needed", Microsoft "There is no action for users of this
#: service to take". Not "no user action": that is how exploits without a click are described.
_SERVICE_FIXED = r"no customer action is (needed|required)|no action for (users|customers) of this service to take"
#: The feeds behind each fact a priority rests on (``Assessment.cause``): a raise is news only if the
#: site's last matching had them already. A feed's first load raises findings of years: no news.
CAUSE_FEEDS = {
    "kev": ("cisa_kev",),
    "euvd": ("euvd",),
    "ssvc": ("cvelist",),
    "msrc": ("msrc",),
    "exploit": ("rapid7_content", "metasploit", "nuclei", "exploitdb"),
    "etr": ("rapid7_blog",),
    "epss": ("epss",),
    "cvss": ("cvelist", "nvd"),
}
#: A score that comes only now raises a finding of a new CVE: news; of an old one (NVD scoring the CVEs
#: of years past): a correction.
RECENT = timedelta(days=30)
#: Triage that a raise does not undo: no news about such a finding.
_SETTLED = frozenset({"not_affected", "mitigated", "resolved"})


@dataclass(frozen=True, slots=True)
class MatchSummary:
    site_id: uuid.UUID
    software: int
    findings: int
    new: int
    resolved: int
    took_ms: int
    #: Events for the digest and the P1 mails.
    news: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {**asdict(self), "site_id": str(self.site_id)}


@dataclass(slots=True)
class _Entry:
    """A software entry and where to look it up."""

    id: uuid.UUID
    vendor: str
    product: str
    version: str
    platform: str
    exposure: str
    installations: int = 0
    lookups: list[tuple[str, str]] = field(default_factory=list)
    #: (release, kernel, installed ABI as ``0:5.15.0-161``)
    kernels: list[tuple[str, str, str]] = field(default_factory=list)
    #: The machine's release is unknown; every release with data was tried.
    guessed: bool = False
    #: A kernel image older than another one of the same kernel on the site: not matched.
    superseded: bool = False
    #: Windows itself: Microsoft's name for the release, and the build compared instead of ``version``.
    windows: WindowsRelease | None = None
    #: How the product was identified (``identity/resolve.py``), for the evidence.
    via: str = ""
    #: The version compared instead of ``version``: the one in the name ("Python 3.14.3").
    compared: str = ""
    #: When the site's mapping rule for its name was made.
    decided_at: datetime | None = None
    #: Added or changed by hand or with a list, or moved to new exposures of its asset groups, since the last
    #: matching began: its new findings and raises are no news.
    quiet: bool = False
    #: The import replaced its version since the last matching began: findings the new version is not
    #: affected by resolve as "updated to ...".
    replaced: bool = False


@dataclass(slots=True)
class _Match:
    verdict: str
    confidence: str
    evidence: list[dict[str, Any]]


@dataclass(slots=True)
class _Known:
    """What a matching has read about vulnerabilities, kept from batch to batch of one site: the entries of
    one product follow each other, and each brings the same CVEs."""

    facts: dict[str, Facts] = field(default_factory=dict)
    rejected: set[str] = field(default_factory=set)
    published: dict[str, datetime | None] = field(default_factory=dict)
    #: InsightVM has a check for it.
    checks: set[str] = field(default_factory=set)
    #: Its vendor fixed it in its own service.
    serviced: set[str] = field(default_factory=set)
    #: The vulnerabilities each question was asked about: one the answer lacks has none.
    asked: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))

    def new(self, question: str, vuln_ids: Iterable[str]) -> list[str]:
        """Of ``vuln_ids``, those ``question`` was not asked about yet; from now on it was."""
        asked = self.asked[question]
        new = sorted(set(vuln_ids) - asked)
        asked.update(new)
        return new


def _chunks[T](items: Sequence[T]) -> Iterable[Sequence[T]]:
    for start in range(0, len(items), _CHUNK):
        yield items[start : start + _CHUNK]


async def _releases_with_data(db: AsyncSession) -> dict[str, list[str]]:
    """Per distribution, the releases its feed has fetched (from the feeds' cursors)."""
    found: dict[str, list[str]] = {}
    for distro, feed in DISTRO_FEEDS.items():
        cursor = await db.scalar(select(SourceState.cursor).where(SourceState.name == feed))
        found[distro] = sorted((cursor or {}).get("files", {}))
    return found


async def _entries(
    db: AsyncSession,
    site_id: uuid.UUID,
    quiet_since: datetime | None = None,
    noise: Sequence[Mapping[str, str]] = (),
) -> list[_Entry]:
    """The site's software and where to look each up; ``quiet_since``: when the last matching began; ``noise``:
    the kinds the site leaves out (``inventory/noise.py``)."""
    rows = (
        await db.execute(
            select(
                Software.id,
                Software.vendor,
                Software.product,
                Software.version,
                Software.platform,
                Software.exposure,
                Software.is_os,
                Software.installations,
                Software.changed_at,
                Software.replaced_at,
                Software.type,
                Software.family,
            ).where(Software.site_id == site_id)
        )
    ).all()
    available = await _releases_with_data(db)
    entries: list[_Entry] = []
    ubuntu_packages: list[tuple[_Entry, str]] = []  # entry, release: to look up under its source package
    kernel_images: list[tuple[_Entry, str, str]] = []  # entry, release, kernel release
    rpm_kernels: list[tuple[_Entry, str]] = []  # entry, release
    named: list[_Entry] = []  # identified by vendor and product, all at once below
    for row in rows:
        entry = _Entry(row.id, row.vendor, row.product, row.version, row.platform, row.exposure, row.installations)
        entry.quiet = row.changed_at is not None and quiet_since is not None and row.changed_at >= quiet_since
        entry.replaced = row.replaced_at is not None and quiet_since is not None and row.replaced_at >= quiet_since
        entries.append(entry)
        if filtered(row.type, row.family, noise):
            entry.via = "filtered"
            continue
        if row.is_os and (windows := windows_release(row.vendor, row.product, row.version)) is not None:
            entry.windows = windows
            if key := windows.key:
                entry.lookups.append(("vp", key))
        if identified_by_name(row.vendor, row.product, row.platform, is_os=row.is_os):
            named.append(entry)
            continue
        found = distro_of(row.platform)
        if row.is_os or found is None:
            continue  # Windows (above) or Linux itself; a distribution without advisory data
        distro, release = found
        entry.guessed = release is None
        for version in [release] if release else available.get(distro.id, []):
            key = release_key(distro, version)
            if not distro.by_source:
                if _RPM_KERNEL.match(row.product):
                    rpm_kernels.append((entry, key))
                elif not _RPM_KERNEL_PART.match(row.product):
                    entry.lookups.append(("distro", f"{key}/{row.product}"))
            elif kernel := kernel_release(row.product):
                kernel_images.append((entry, key, kernel))
            else:
                ubuntu_packages.append((entry, key))
    await _resolve_ubuntu(db, ubuntu_packages)
    await _resolve_kernels(db, kernel_images)
    _resolve_rpm_kernels(rpm_kernels)
    resolver = await Resolver.load(db, site_id, [(entry.vendor, entry.product) for entry in named])
    for entry in named:
        resolution = resolver.resolve(entry.vendor, entry.product)
        entry.lookups.extend(resolution.keys)
        entry.via = resolution.via
        entry.decided_at = resolution.decided_at
        entry.compared = resolution.version
    _drop_duplicates(named)
    return entries


def _drop_duplicates(named: list[_Entry]) -> None:
    """Of entries that are one product and version on one platform and exposure, one keeps the findings
    (the most installations, then the shortest name): Python's installer lists the interpreter twice,
    as "Python 3.14.3 (64-bit)" and "Python 3.14.3 Core Interpreter (64-bit)"."""
    same: dict[tuple[object, ...], list[_Entry]] = defaultdict(list)
    for entry in named:
        if entry.lookups:
            ident = (tuple(sorted(entry.lookups)), entry.compared or entry.version, entry.platform, entry.exposure)
            same[ident].append(entry)
    for group in same.values():
        keep = min(group, key=lambda entry: (-entry.installations, len(entry.product), entry.product))
        for entry in group:
            if entry is not keep:
                entry.lookups, entry.via = [], "duplicate"


def _resolve_rpm_kernels(kernels: list[tuple[_Entry, str]]) -> None:
    """Match the newest version of each RPM kernel and stream ("5.15.0" for UEK 7), once: by its image."""
    groups: dict[tuple[str, str, str], list[_Entry]] = defaultdict(list)
    for entry, release in kernels:
        match = _RPM_KERNEL.match(entry.product)
        stream = entry.version.split(":", 1)[-1].partition("-")[0]
        if match is not None:
            groups[(release, match.group(1), stream)].append(entry)
    for (release, _, _), members in groups.items():
        newest = members[0]
        for entry in members[1:]:
            order = compare_rpm(entry.version, newest.version)
            # The image ("-core") stands for its kernel; the bare name is its metapackage.
            if order > 0 or (order == 0 and entry.product.endswith("-core")):
                newest = entry
        for entry in members:
            if entry is newest:
                entry.lookups.append(("distro", f"{release}/{entry.product.removesuffix('-core')}"))
            elif compare_rpm(entry.version, newest.version) < 0:
                entry.superseded = True


async def _resolve_ubuntu(db: AsyncSession, packages: list[tuple[_Entry, str]]) -> None:
    """Look Ubuntu packages up under their source package (no source known: no CVE names the package)."""
    wanted: dict[str, set[str]] = defaultdict(set)
    for entry, release in packages:
        wanted[release].add(entry.product)
    sources: dict[tuple[str, str], str] = {}
    for release, names in wanted.items():
        for chunk in _chunks(sorted(names)):
            rows = await db.execute(
                select(DistroPackage.name, DistroPackage.source).where(
                    DistroPackage.release == release, DistroPackage.name.in_(chunk)
                )
            )
            sources.update({(release, name): source for name, source in rows})
    for entry, release in packages:
        if (source := sources.get((release, entry.product))) is not None:
            entry.lookups.append(("distro", f"{release}/src:{source}"))


async def _resolve_kernels(db: AsyncSession, images: list[tuple[_Entry, str, str]]) -> None:
    """Find the kernel an Ubuntu kernel image belongs to: ``5.15.0-161-generic`` is ``linux`` on 22.04."""
    releases = sorted({release for _, release, _ in images})
    kernels: dict[str, list[tuple[str, str, list[str]]]] = defaultdict(list)
    if releases:
        rows = await db.execute(
            select(DistroKernel.release, DistroKernel.name, DistroKernel.version, DistroKernel.flavors).where(
                DistroKernel.release.in_(releases)
            )
        )
        for release, name, version, flavors in rows:
            kernels[release].append((name, version, list(flavors)))
    newest: dict[tuple[str, str], int] = {}
    resolved: list[tuple[_Entry, str, str, str, int]] = []  # entry, release, kernel, version, ABI
    for entry, release, image in images:
        parts = split_kernel_release(image)
        if parts is None:
            continue
        version, abi, flavor = parts
        candidates = [name for name, v, flavors in kernels.get(release, []) if v == version and flavor in flavors]
        if not candidates:
            continue
        name = min(candidates, key=lambda n: (_HARDWARE_KERNEL.search(n) is not None, len(n), n))
        resolved.append((entry, release, name, version, int(abi)))
        newest[(release, name)] = max(newest.get((release, name), 0), int(abi))
    for entry, release, name, version, number in resolved:
        if number < newest[(release, name)]:
            entry.superseded = True
        else:
            entry.kernels.append((release, name, f"0:{version}-{number}"))


async def _weights(db: AsyncSession, site_id: uuid.UUID, entries: list[_Entry]) -> dict[uuid.UUID, int]:
    """What matching each entry brings into memory: the affected-product rows under its keys (each may become
    a match) and the findings it has, resolved ones included. Counted, not read."""
    by_type: dict[str, set[str]] = defaultdict(set)
    for entry in entries:
        for key_type, key in entry.lookups:
            by_type[key_type].add(key)
    rows: dict[tuple[str, str], int] = {}
    for key_type, keys in by_type.items():
        for chunk in _chunks(sorted(keys)):
            under_keys = await db.execute(
                select(VulnAffected.key, func.count())
                .where(VulnAffected.key_type == key_type, VulnAffected.key.in_(chunk))
                .group_by(VulnAffected.key)
            )
            rows.update({(key_type, key): count for key, count in under_keys})
    kernels: dict[tuple[str, str], int] = {}
    if releases := sorted({release for entry in entries for release, _, _ in entry.kernels}):
        of_kernels = await db.execute(
            select(KernelAffected.release, KernelAffected.kernel, func.count())
            .where(KernelAffected.release.in_(releases))
            .group_by(KernelAffected.release, KernelAffected.kernel)
        )
        kernels = {(release, kernel): count for release, kernel, count in of_kernels}
    of_entries = await db.execute(
        select(Finding.software_id, func.count())
        .where(Finding.site_id == site_id, Finding.software_id.is_not(None))
        .group_by(Finding.software_id)
    )
    findings: dict[uuid.UUID | None, int] = {software_id: count for software_id, count in of_entries}
    return {
        entry.id: sum(rows.get(lookup, 0) for lookup in entry.lookups)
        + sum(kernels.get((release, kernel), 0) for release, kernel, _ in entry.kernels)
        + findings.get(entry.id, 0)
        for entry in entries
    }


def _batches(entries: list[_Entry], weights: Mapping[uuid.UUID, int]) -> Iterator[list[_Entry]]:
    """The entries in batches of at most ``_BATCH_WEIGHT`` and ``_BATCH_ENTRIES`` entries; an entry that
    weighs more by itself (an old browser with every CVE since its build) is a batch of its own. Entries
    looked up under the same key follow each other: their rows are read once, and the vulnerabilities
    they share are known from the batch before (``_Known``)."""

    def lookup(entry: _Entry) -> tuple[list[tuple[str, str]], list[tuple[str, str, str]], str]:
        return sorted(entry.lookups), sorted(entry.kernels), entry.id.hex

    batch: list[_Entry] = []
    weight = 0
    for entry in sorted(entries, key=lookup):
        heavy = weights.get(entry.id, 0)
        if batch and (weight + heavy > _BATCH_WEIGHT or len(batch) >= _BATCH_ENTRIES):
            yield batch
            batch, weight = [], 0
        batch.append(entry)
        weight += heavy
    if batch:
        yield batch


async def _statements(db: AsyncSession, entries: list[_Entry]) -> dict[tuple[str, str], list[tuple[str, Statement]]]:
    """The affected-product rows under every key the entries are looked up by."""
    by_type: dict[str, set[str]] = defaultdict(set)
    for entry in entries:
        for key_type, key in entry.lookups:
            by_type[key_type].add(key)
    found: dict[tuple[str, str], list[tuple[str, Statement]]] = defaultdict(list)
    builds: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)  # (distro key, CVE) → all builds
    for key_type, keys in by_type.items():
        for chunk in _chunks(sorted(keys)):
            rows = await db.execute(
                select(
                    VulnAffected.vuln_id,
                    VulnAffected.feed,
                    VulnAffected.origin,
                    VulnAffected.key,
                    VulnAffected.ranges,
                    VulnAffected.quality,
                    VulnAffected.default_status,
                    VulnAffected.advisory,
                    VulnAffected.severity,
                    VulnAffected.note,
                    VulnAffected.platforms,
                ).where(VulnAffected.key_type == key_type, VulnAffected.key.in_(chunk))
            )
            for row in rows:
                if key_type == "distro":
                    # Every advisory's build of the fix, each with its advisory: merged below.
                    extra = {"advisory": row.advisory or "", "severity": row.severity or "", "note": row.note or ""}
                    builds[(row.key, row.vuln_id)] += [{**interval, **extra} for interval in row.ranges or []]
                    continue
                statement = Statement(
                    feed=row.feed,
                    key=row.key,
                    ranges=list(row.ranges or []),
                    quality=row.quality,
                    default_status=row.default_status,
                    origin=row.origin,
                    advisory=row.advisory,
                    severity=row.severity,
                    note=row.note,
                    systems=families(*row.platforms),
                )
                found[(key_type, row.key)].append((row.vuln_id, statement))
    for (key, vuln_id), ranges in builds.items():
        release = key.partition("/")[0]
        feed = DISTRO_FEEDS.get(release.partition(":")[0], "")
        found[("distro", key)].append(
            (vuln_id, Statement(feed=feed, key=key, ranges=ranges, distro=True, origin=release))
        )
    return found


async def _kernel_rows(db: AsyncSession, entries: list[_Entry]) -> dict[tuple[str, str], list[tuple[str, Statement]]]:
    pairs = sorted({(release, kernel) for entry in entries for release, kernel, _ in entry.kernels})
    found: dict[tuple[str, str], list[tuple[str, Statement]]] = {}
    for release, kernel in pairs:
        rows = await db.execute(
            select(KernelAffected.vuln_id, KernelAffected.fixed, KernelAffected.severity).where(
                KernelAffected.release == release, KernelAffected.kernel == kernel
            )
        )
        found[(release, kernel)] = [
            (
                vuln_id,
                Statement(
                    feed=UBUNTU_FEED,
                    key=f"{release}/kernel:{kernel}",
                    ranges=[
                        {"status": AFFECTED, "scheme": "deb", "fixed": fixed, "severity": severity or ""}
                        if fixed
                        else {"status": "unknown", "scheme": "deb", "severity": severity or "", "note": UNFIXED_NOTE}
                    ],
                    distro=True,
                    origin=release,
                ),
            )
            for vuln_id, fixed, severity in rows
        ]
    return found


def _evidence(version: str, statement: Statement, outcome: Outcome) -> dict[str, Any]:
    item = {
        "feed": statement.feed,
        "key": statement.key,
        "origin": statement.origin,
        "verdict": outcome.verdict,
        "installed": version,
        "advisory": statement.advisory,
        "severity": statement.severity,
        **outcome.detail,
    }
    return {name: value for name, value in item.items() if value not in (None, "")}


def _on_build_line(item: dict[str, Any], release: WindowsRelease) -> dict[str, Any]:
    """Evidence on a Windows build line: the build that fixes it, and why the verdict stays open."""
    fixed = (item.get("interval") or {}).get("fixed")
    return {**item, **({"fixed": fixed} if fixed else {}), "note": release.note}


def _decides(statement: Statement, outcome: Outcome) -> bool:
    """Whether a statement's verdict counts: always, except NVD's, an ADP's and BSI's that bound no version (see
    above)."""
    bounded_only = statement.feed in (NVD_FEED, WID_FEED) or statement.origin.startswith("adp:")
    if not bounded_only or outcome.verdict == NOT_AFFECTED:
        return True
    interval = outcome.detail.get("interval") or {}
    return outcome.verdict == AFFECTED and any(interval.get(bound) for bound in ("fixed", "last_affected", "exact"))


def _evaluate(
    entries: list[_Entry],
    statements: dict[tuple[str, str], list[tuple[str, Statement]]],
    kernels: dict[tuple[str, str], list[tuple[str, Statement]]],
) -> dict[tuple[uuid.UUID, str], _Match]:
    matches: dict[tuple[uuid.UUID, str], _Match] = {}
    for entry in entries:
        version = entry.windows.build if entry.windows is not None else entry.compared or entry.version
        family = family_of(entry.platform)
        seen: dict[str, list[tuple[str, Statement, Outcome]]] = defaultdict(list)
        for lookup in entry.lookups:
            for vuln_id, statement in statements.get(lookup, []):
                if applies(statement.systems, family):
                    outcome = evaluate(version, statement)
                    if _decides(statement, outcome):
                        seen[vuln_id].append((version, statement, outcome))
        for release, kernel, installed in entry.kernels:
            for vuln_id, statement in kernels.get((release, kernel), []):
                seen[vuln_id].append((installed, statement, evaluate_distro(installed, statement)))
        for vuln_id, results in seen.items():
            verdict = combine(outcome for _, _, outcome in results)
            if verdict == NOT_AFFECTED:
                continue
            confidence = "confirmed" if verdict == AFFECTED and not entry.guessed else "probable"
            deciding = [_evidence(v, s, o) for v, s, o in results if o.verdict == verdict]
            # The distribution's statements first, then the vendor's: the first with a fix names it (``fixes.py``).
            evidence = sorted(deciding, key=authority)[:_MAX_EVIDENCE]
            if entry.windows is not None and verdict == UNKNOWN:
                evidence = [_on_build_line(item, entry.windows) for item in evidence]
            if entry.via in VIA:
                evidence = [{**item, "via": entry.via} for item in evidence]
            matches[(entry.id, vuln_id)] = _Match(verdict, confidence, evidence)
    return matches


async def _facts(
    db: AsyncSession, vuln_ids: Sequence[str]
) -> tuple[dict[str, Facts], set[str], dict[str, datetime | None]]:
    """Priority facts per vulnerability, the vulnerabilities that were rejected, and when each was published."""
    rows: dict[str, Any] = {}
    kev: set[str] = set()
    epss: dict[str, float] = {}
    exploits: dict[str, set[str]] = defaultdict(set)
    etr: set[str] = set()
    euvd: set[str] = set()
    msrc: set[str] = set()
    for chunk in _chunks(vuln_ids):
        for row in await db.execute(
            select(
                Vulnerability.id,
                Vulnerability.state,
                Vulnerability.cvss_score,
                Vulnerability.attack_vector,
                Vulnerability.ssvc_exploitation,
                Vulnerability.ssvc_automatable,
                Vulnerability.published_at,
            ).where(Vulnerability.id.in_(chunk))
        ):
            rows[row.id] = row
        kev.update(await db.scalars(select(KevEntry.cve_id).where(KevEntry.cve_id.in_(chunk))))
        scores = await db.execute(select(EpssScore.cve_id, EpssScore.score).where(EpssScore.cve_id.in_(chunk)))
        epss.update({cve: score for cve, score in scores})
        # A definition's exploits are the definition's: they count for a CVE where it names that CVE alone.
        # Metasploit's modules name their own CVEs (below).
        other = aliased(Rapid7VulnerabilityCve)
        alone = ~exists().where(
            other.rapid7_id == Rapid7VulnerabilityCve.rapid7_id, other.cve_id != Rapid7VulnerabilityCve.cve_id
        )
        known = await db.execute(
            select(Rapid7VulnerabilityCve.cve_id, Rapid7Vulnerability.exploits)
            .join(Rapid7Vulnerability, Rapid7Vulnerability.id == Rapid7VulnerabilityCve.rapid7_id)
            .where(
                Rapid7VulnerabilityCve.cve_id.in_(chunk),
                func.jsonb_array_length(Rapid7Vulnerability.exploits) > 0,
                alone,
            )
        )
        for cve, items in known:
            exploits[cve].update(str(item.get("source")) for item in items)
        modules = await db.scalars(
            select(MetasploitModuleCve.cve_id)
            .join(MetasploitModule, MetasploitModule.fullname == MetasploitModuleCve.module)
            .where(MetasploitModuleCve.cve_id.in_(chunk), MetasploitModule.type.in_(EXPLOIT_MODULES))
            .distinct()
        )
        for cve in modules:
            exploits[cve].add("metasploit")
        for cve in await db.scalars(select(NucleiTemplate.cve_id).where(NucleiTemplate.cve_id.in_(chunk))):
            exploits[cve].add("nuclei")
        # Exploit-DB's own list; an entry that only crashes the service ("dos") raises no priority.
        entries = await db.scalars(
            select(ExploitdbEntryCve.cve_id)
            .join(ExploitdbEntry, ExploitdbEntry.id == ExploitdbEntryCve.exploit_id)
            .where(ExploitdbEntryCve.cve_id.in_(chunk), ExploitdbEntry.type != "dos")
            .distinct()
        )
        for cve in entries:
            exploits[cve].add("exploitdb")
        euvd.update(
            await db.scalars(
                select(EuvdEntry.cve_id).where(EuvdEntry.cve_id.in_(chunk), EuvdEntry.exploited_since.is_not(None))
            )
        )
        msrc.update(
            await db.scalars(select(MsrcStatus.cve_id).where(MsrcStatus.cve_id.in_(chunk), MsrcStatus.exploited))
        )
        etr.update(
            await db.scalars(
                select(Rapid7PostCve.cve_id)
                .join(Rapid7Post, Rapid7Post.guid == Rapid7PostCve.guid)
                .where(Rapid7PostCve.cve_id.in_(chunk), Rapid7Post.kind == "etr")
                .distinct()
            )
        )
    facts = {
        vuln_id: Facts(
            kev=vuln_id in kev,
            euvd_exploited=vuln_id in euvd,
            epss=epss.get(vuln_id),
            cvss=row.cvss_score,
            attack_vector=row.attack_vector,
            ssvc_exploitation=row.ssvc_exploitation,
            ssvc_automatable=row.ssvc_automatable,
            msrc_exploited=vuln_id in msrc,
            exploits=tuple(source for source in EXPLOITS if source in exploits.get(vuln_id, ())),
            etr=vuln_id in etr,
        )
        for vuln_id, row in rows.items()
    }
    rejected = {vuln_id for vuln_id, row in rows.items() if row.state == "rejected"}
    return facts, rejected, {vuln_id: row.published_at for vuln_id, row in rows.items()}


async def _learn(db: AsyncSession, known: _Known, vuln_ids: Iterable[str]) -> None:
    """Read the facts of the vulnerabilities among ``vuln_ids`` that an earlier batch did not bring."""
    if new := known.new("facts", vuln_ids):
        facts, rejected, published = await _facts(db, new)
        known.facts.update(facts)
        known.rejected.update(rejected)
        known.published.update(published)


async def _owners(db: AsyncSession, site_id: uuid.UUID) -> dict[uuid.UUID, set[uuid.UUID]]:
    """The teams that own each software entry of the site."""
    owners: dict[uuid.UUID, set[uuid.UUID]] = defaultdict(set)
    owned = await db.execute(
        select(SoftwareTeam.software_id, SoftwareTeam.team_id)
        .join(Software, Software.id == SoftwareTeam.software_id)
        .where(Software.site_id == site_id)
    )
    for software_id, team_id in owned:
        owners[software_id].add(team_id)
    return owners


async def _confirm_by_rapid7(
    db: AsyncSession,
    site_id: uuid.UUID,
    matches: dict[tuple[uuid.UUID, str], _Match],
    owners: Mapping[uuid.UUID, set[uuid.UUID]],
) -> None:
    """Confirm what InsightVM finds on the machines of the teams that own the software (of the site, if none)."""
    cves = sorted({vuln_id for _, vuln_id in matches})
    on_site: dict[str, list[str]] = {}
    on_team: dict[tuple[str, uuid.UUID], list[str]] = {}
    for chunk in _chunks(cves):
        sites = await db.execute(
            select(Rapid7Detection.cve_id, Rapid7Detection.rapid7_ids).where(
                Rapid7Detection.site_id == site_id, Rapid7Detection.cve_id.in_(chunk)
            )
        )
        on_site.update({cve: ids for cve, ids in sites})
        teams = await db.execute(
            select(Rapid7DetectionTeam.cve_id, Rapid7DetectionTeam.team_id, Rapid7DetectionTeam.rapid7_ids).where(
                Rapid7DetectionTeam.site_id == site_id, Rapid7DetectionTeam.cve_id.in_(chunk)
            )
        )
        on_team.update({(cve, team): ids for cve, team, ids in teams})
    if not on_site:
        return
    for (software_id, cve), match in matches.items():
        if cve not in on_site:
            continue
        if owning := owners.get(software_id):
            checks = sorted({check for team in owning for check in on_team.get((cve, team), [])})
            where = "the teams that own this software"
        else:
            checks, where = on_site[cve], "this site"
        if not checks:
            continue  # found on other teams' machines only
        detection = {
            "feed": RAPID7_DETECTIONS,
            "key": ", ".join(checks),
            "verdict": AFFECTED,
            "note": f"InsightVM finds it on machines of {where}",
        }
        match.verdict, match.confidence = AFFECTED, "confirmed"
        match.evidence = [detection, *match.evidence][:_MAX_EVIDENCE]


async def _out_of_window(
    db: AsyncSession, entries: list[_Entry], matches: dict[tuple[uuid.UUID, str], _Match]
) -> dict[tuple[uuid.UUID, str], str]:
    """Matches whose CVE is older than the window, and not new in KEV either, with the reason: on a
    Windows build line, on a browser, and open verdicts on other Microsoft software (no fixed build named)."""
    reasons: dict[uuid.UUID, str] = {}
    for entry in entries:
        if entry.windows is not None:
            if not entry.windows.exact:
                reasons[entry.id] = OUT_OF_WINDOW
        elif is_browser(entry.lookups):  # before Microsoft's rule: Edge names its fixed versions
            reasons[entry.id] = BROWSER_OUT_OF_WINDOW
        elif canonical_vendor(entry.vendor) == "microsoft":
            reasons[entry.id] = MICROSOFT_OUT_OF_WINDOW
    whatever_the_verdict = (OUT_OF_WINDOW, BROWSER_OUT_OF_WINDOW)
    pairs = [
        pair
        for pair, match in matches.items()
        if reasons.get(pair[0]) in whatever_the_verdict or (pair[0] in reasons and match.verdict == UNKNOWN)
    ]
    since = utcnow() - WINDOW
    recent: set[str] = set()
    for chunk in _chunks(sorted({vuln_id for _, vuln_id in pairs})):
        recent.update(
            await db.scalars(
                select(Vulnerability.id).where(Vulnerability.id.in_(chunk), Vulnerability.published_at >= since)
            )
        )
        recent.update(
            await db.scalars(
                select(KevEntry.cve_id).where(KevEntry.cve_id.in_(chunk), KevEntry.date_added >= since.date())
            )
        )
    return {pair: reasons[pair[0]] for pair in pairs if pair[1] not in recent}


async def _left_to_rapid7(
    db: AsyncSession,
    entries: list[_Entry],
    matches: dict[tuple[uuid.UUID, str], _Match],
    imported: datetime | None,
) -> dict[tuple[uuid.UUID, str], str]:
    """Open verdicts the radar leaves to InsightVM (a Windows build line, Microsoft software without a fixed
    build) that InsightVM has answered: it had a check for the CVE a week before the site's last import
    (``imported``), and finds it on none of the machines whose detections would have confirmed the match
    (``_confirm_by_rapid7``)."""
    left = {
        entry.id
        for entry in entries
        if (entry.windows is not None and not entry.windows.exact)
        or (entry.windows is None and canonical_vendor(entry.vendor) == "microsoft")
    }
    pairs = [pair for pair, match in matches.items() if pair[0] in left and match.verdict == UNKNOWN]
    if not pairs or imported is None:  # no InsightVM data for the site: nothing to go by
        return {}
    settled = (imported - CHECK_SETTLED).date()
    checked: set[str] = set()
    for chunk in _chunks(sorted({vuln_id for _, vuln_id in pairs})):
        checked.update(
            await db.scalars(
                select(Rapid7VulnerabilityCve.cve_id)
                .join(Rapid7Vulnerability, Rapid7Vulnerability.id == Rapid7VulnerabilityCve.rapid7_id)
                .where(Rapid7VulnerabilityCve.cve_id.in_(chunk), Rapid7Vulnerability.added <= settled)
                .distinct()
            )
        )
    return {pair: CHECKED_BY_RAPID7 for pair in pairs if pair[1] in checked}


async def _fixed_in_service(
    db: AsyncSession, matches: dict[tuple[uuid.UUID, str], _Match], known: _Known
) -> dict[tuple[uuid.UUID, str], str]:
    """Open verdicts on CVEs that the vendor fixed in its own service (``FIXED_IN_SERVICE``)."""
    pairs = [pair for pair, match in matches.items() if match.verdict == UNKNOWN]
    for chunk in _chunks(known.new("serviced", (vuln_id for _, vuln_id in pairs))):
        known.serviced.update(
            await db.scalars(
                select(Vulnerability.id).where(
                    Vulnerability.id.in_(chunk), Vulnerability.description.regexp_match(_SERVICE_FIXED, flags="i")
                )
            )
        )
    return {pair: FIXED_IN_SERVICE for pair in pairs if pair[1] in known.serviced}


_FINDING_COLUMNS = (
    "id",
    "site_id",
    "software_id",
    "vuln_id",
    "vendor",
    "product",
    "version",
    "platform",
    "verdict",
    "confidence",
    "priority",
    "priority_reason",
    "evidence",
    "status",
    "status_reason",
    "triaged_by",
    "triaged_at",
    "review_by",
    "is_baseline",
    "in_kev",
    "detected",
    "rapid7_checks",
    "first_seen",
    "last_matched",
    "resolved_at",
)
_FACTS = (
    "vendor",
    "product",
    "version",
    "platform",
    "verdict",
    "confidence",
    "priority",
    "priority_reason",
    "evidence",
    "in_kev",
    "detected",
    "rapid7_checks",
)
#: What a matching decides of a finding that exists (``_write``); its triage and whether it was news
#: stay as they are in the table, also when someone changed them after the matching read the findings.
_UPDATED = (*_FACTS, "last_matched")
#: A finding that applies again starts afresh: the triage of before was about what then applied.
_REOPENED = (*_UPDATED, "status", "status_reason", "resolved_at", "triaged_by", "triaged_at", "review_by")
#: News raised a finding with an accepted risk to P1 or P2: the acceptance ends (``triage.py``).
_ACCEPTANCE_ENDED = (*_UPDATED, "status", "status_reason", "review_by", "triaged_by", "triaged_at")
_NO_TRIAGE = {"triaged_by": None, "triaged_at": None, "review_by": None}


async def _feeds_with_data(db: AsyncSession) -> dict[str, str | None]:
    """The feeds with data, each with the tag a matching records: its name, with the generation once all
    its records were normalised again (``cvelist@2``, ``SourceState.generation``). None while that runs
    (an odd generation), and from the update that brought a better normaliser until it starts (the matcher
    the update brought may read the old records anew): what it brings meanwhile are corrections, however
    many matchings there are. None too while a feed's first load is still being fetched over several runs
    (``cursor["loading"]``, BSI's walk): what it brings is records of years, not news."""
    rows = await db.execute(
        select(SourceState.name, SourceState.generation, SourceState.cursor, SourceState.normalizer_version).where(
            SourceState.normalized_through.is_not(None)
        )
    )
    return {
        name: None
        if generation % 2 or (cursor or {}).get("loading") or version < normalizer_version(name)
        else (f"{name}@{generation}" if generation else name)
        for name, generation, cursor, version in rows
    }


def _settled(before: Mapping[str, str | None], after: Mapping[str, str | None]) -> dict[str, str | None]:
    """The feeds' tags as a matching found them before and after reading the data: None for a feed whose
    normalisation of all records started or ended in between, since part of what was read may be its."""
    return {
        name: after.get(name) if before.get(name) == after.get(name) else None for name in before.keys() | after.keys()
    }


def _news(match: _Match, known_feeds: frozenset[str] | None, feeds: Mapping[str, str | None]) -> bool:
    """Whether a new finding is news: not the site's first matching, and decided by a feed it had before,
    as it is now (a feed whose records were all normalised again brings corrections)."""
    return known_feeds is not None and any(
        feeds.get(str(item.get("feed")), item.get("feed")) in known_feeds for item in match.evidence
    )


def _newly_identified(entry: _Entry, match: _Match, identity: tuple[bool, datetime | None]) -> bool:
    """A finding only a new way of identifying the software brings: a mapping rule made since the last
    matching, or a new version of identity resolution where the plain lookup key did not find it."""
    reidentified, since = identity
    if entry.decided_at is not None and since is not None and entry.decided_at > since:
        return True
    if reidentified and entry.via:
        plain = vp_key(entry.vendor, entry.product)
        return not any(item.get("key") == plain for item in match.evidence)
    return False


def _level(priority: str) -> int:
    return int(priority[1:])


def _raised_by_news(
    cause: str,
    published: datetime | None,
    known_feeds: frozenset[str] | None,
    feeds: Mapping[str, str | None],
    now: datetime,
) -> bool:
    """Whether a raise to P1 or P2 by ``cause`` is news (see ``CAUSE_FEEDS`` and ``RECENT``)."""
    if known_feeds is None or cause not in CAUSE_FEEDS:
        return False
    if any(feed in feeds and feeds[feed] not in known_feeds for feed in CAUSE_FEEDS[cause]):
        return False
    return cause != "cvss" or (published is not None and now - published <= RECENT)


def _detected(evidence: Iterable[Mapping[str, Any]]) -> bool:
    return any(item.get("feed") == RAPID7_DETECTIONS for item in evidence)


def _new_facts(
    site_id: uuid.UUID,
    row: Mapping[str, Any],
    match: _Match,
    level: str,
    reason: str,
    now: datetime,
    known_feeds: frozenset[str],
    feeds: Mapping[str, str | None],
) -> list[dict[str, Any]]:
    """News about a finding that stays: InsightVM detects it now (``detected``: the radar shows it, never a mail,
    the radar named the finding before); a fix is named now (``fix``), by a feed the site's last matching had
    already (a feed's first load brings fixes of years)."""
    events = []
    if _detected(match.evidence) and not _detected(row["evidence"] or []):
        events.append(_event(site_id, row["id"], "detected", level, reason, now) | {"alerted_at": now})
    fix = first_fix(match.evidence)
    if fix is not None and first_fix(row["evidence"] or []) is None and feeds.get(fix.feed, fix.feed) in known_feeds:
        events.append(_event(site_id, row["id"], "fix", level, reason, now))
    return events


def _event(
    site_id: uuid.UUID,
    finding_id: uuid.UUID,
    kind: str,
    priority: str,
    reason: str,
    now: datetime,
    previous: str | None = None,
) -> dict[str, Any]:
    return {
        "site_id": site_id,
        "finding_id": finding_id,
        "kind": kind,
        "priority": priority,
        "previous": previous,
        "reason": reason[:200],
        "at": now,
        "alerted_at": None,
    }


async def _write(
    db: AsyncSession,
    site_id: uuid.UUID,
    entries: list[_Entry],
    matches: dict[tuple[uuid.UUID, str], _Match],
    known: _Known,
    *,
    known_feeds: frozenset[str] | None,
    left_out: dict[tuple[uuid.UUID, str], str],
    identity: tuple[bool, datetime | None] = (False, None),
    feeds: Mapping[str, str | None] | None = None,
    detected: Collection[str] = frozenset(),
) -> tuple[int, int, int]:
    """Bring the findings of ``entries`` (a batch of the site's software) in line with ``matches``, all the
    matches of these entries, and record the news; returns how many findings are new, how many resolved,
    and how many events were recorded.

    ``known``: the vulnerabilities' facts, the rejected ones, when each was published, and those InsightVM
    has a check for. ``detected``: the CVEs InsightVM detects on the site's machines. With KEV, the last
    two are stored on each finding, for the pages' counts and filters.

    ``known_feeds``: the feeds the site's last matching had, None for its first matching; ``feeds``: the
    feeds with data now, with their tags (None: not settled).
    ``identity``: whether identity resolution changed since the last matching, and when that was.
    ``left_out``: matches left out, with the reason: their age (Microsoft's monthly updates, a browser's
    CVEs), InsightVM's answer, the vendor's service.
    """
    now = utcnow()
    facts, rejected, published, checks = known.facts, known.rejected, known.published, known.checks
    # A resolved finding's evidence is not read: one that applies again gets the evidence of now.
    evidence = case((Finding.status != "resolved", Finding.evidence), else_=None).label("evidence")
    columns = [evidence if name == "evidence" else getattr(Finding, name) for name in _FINDING_COLUMNS]
    existing: dict[uuid.UUID, dict[str, Any]] = {}
    for chunk in _chunks([entry.id for entry in entries]):
        rows = await db.execute(select(*columns).where(Finding.site_id == site_id, Finding.software_id.in_(chunk)))
        existing.update({row.id: dict(row._mapping) for row in rows})
    by_pair = {(row["software_id"], row["vuln_id"]): row for row in existing.values()}
    by_id = {entry.id: entry for entry in entries}
    changed: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)  # by what the matching decides
    events: list[dict[str, Any]] = []
    new = 0
    for (software_id, vuln_id), match in matches.items():
        entry = by_id[software_id]
        assessment = assess(match.confidence, facts.get(vuln_id, Facts()), entry.exposure)
        level, reason = assessment.priority, assessment.reason
        news = (
            _news(match, known_feeds, feeds or {}) and not entry.quiet and not _newly_identified(entry, match, identity)
        )
        current = {
            "vendor": entry.vendor,
            "product": entry.product,
            "version": entry.version,
            "platform": entry.platform,
            "verdict": match.verdict,
            "confidence": match.confidence,
            "priority": level,
            "priority_reason": reason,
            "evidence": match.evidence,
            "in_kev": facts.get(vuln_id, Facts()).kev,
            "detected": vuln_id in detected,
            "rapid7_checks": vuln_id in checks,
        }
        row = by_pair.get((software_id, vuln_id))
        if row is None:
            new += 1
            finding_id = new_id()
            changed[_FINDING_COLUMNS].append(
                {
                    "id": finding_id,
                    "site_id": site_id,
                    "software_id": software_id,
                    "vuln_id": vuln_id,
                    **current,
                    "status": "new",
                    "status_reason": None,
                    **_NO_TRIAGE,
                    "is_baseline": not news,
                    "first_seen": now,
                    "last_matched": now,
                    "resolved_at": None,
                }
            )
            if news:
                events.append(_event(site_id, finding_id, "new", level, reason, now))
        elif row["status"] == "resolved":
            new += 1
            reopened = {"status": "new", "status_reason": None, "resolved_at": None, "last_matched": now}
            changed[_REOPENED].append({**row, **current, **reopened, **_NO_TRIAGE})
            if news:
                events.append(_event(site_id, row["id"], "reopened", level, reason, now))
        elif any(row[name] != value for name, value in current.items()):
            raised = (
                _level(level) <= 2
                and _level(level) < _level(row["priority"])
                and row["status"] not in _SETTLED
                and not entry.quiet
                and _raised_by_news(assessment.cause, published.get(vuln_id), known_feeds, feeds or {}, now)
            )
            if known_feeds is not None and row["status"] not in _SETTLED:
                events += _new_facts(site_id, row, match, level, reason, now, known_feeds, feeds or {})
            if raised:
                events.append(_event(site_id, row["id"], "raised", level, reason, now, previous=row["priority"]))
            if raised and row["status"] == "risk_accepted":
                ended = {"status": "new", "status_reason": f"risk acceptance ended: raised to {level}", **_NO_TRIAGE}
                changed[_ACCEPTANCE_ENDED].append({**row, **current, **ended, "last_matched": now})
            else:
                changed[_UPDATED].append({**row, **current, "last_matched": now})
    gone: list[dict[str, Any]] = []
    for row in existing.values():
        pair = (row["software_id"], row["vuln_id"])
        if row["status"] == "resolved" or pair in matches:
            continue
        entry = by_id[row["software_id"]]
        if entry.superseded:
            reason = "a newer kernel is installed"
        elif entry.via == "filtered":
            reason = FILTERED
        elif entry.via == "ignored":
            reason = IGNORED
        elif entry.via == "excluded":
            reason = EXCLUDED
        elif entry.via == "duplicate":
            reason = DUPLICATE
        elif row["vuln_id"] in rejected:
            reason = "vulnerability rejected"
        elif pair in left_out:
            reason = left_out[pair]
        elif entry.replaced:
            reason = f"updated to {entry.version}"
        else:
            reason = "no longer affected"
        gone.append({"id": row["id"], "status": "resolved", "status_reason": reason, "resolved_at": now})
    for decided, changes in changed.items():
        await upsert_rows(db, table_of(Finding), changes, key="id", update=decided)
    # Nothing but the three columns: a resolved finding keeps what it said.
    await update_rows(db, table_of(Finding), gone, key="id")
    await copy_rows(db, table_of(FindingEvent), events)
    return new, len(gone), len(events)


async def _resolve_removed(db: AsyncSession, site_id: uuid.UUID) -> int:
    """Resolve the findings of software the site no longer has (a finding outlives its entry, without it);
    returns how many."""
    removed = await db.execute(
        update(Finding)
        .where(Finding.site_id == site_id, Finding.software_id.is_(None), Finding.status != "resolved")
        .values(status="resolved", status_reason=REMOVED, resolved_at=utcnow())
    )
    return removed.rowcount if isinstance(removed, CursorResult) else 0


def _worth_a_finding(match: _Match, facts: Facts | None) -> bool:
    """Not: no fix, and every distribution that says so rates it low or negligible (unless it is exploited)."""
    if match.verdict == AFFECTED or (facts is not None and (facts.kev or facts.euvd_exploited)):
        return True
    severities = {str(item.get("severity", "")).lower() for item in match.evidence}
    return not (
        match.evidence and severities <= _MINOR and all(item.get("key", "").count("/") for item in match.evidence)
    )


async def _rapid7_checks(db: AsyncSession, known: _Known, vuln_ids: Iterable[str]) -> None:
    """Learn which of ``vuln_ids`` InsightVM has a check for (``api/rapid7_coverage.py`` counts and filters by
    this fact, and by whether it detects the CVE on the site's machines)."""
    for chunk in _chunks(known.new("checks", vuln_ids)):
        known.checks.update(
            await db.scalars(select(Rapid7VulnerabilityCve.cve_id).where(Rapid7VulnerabilityCve.cve_id.in_(chunk)))
        )


async def match_site(sessionmaker: async_sessionmaker[AsyncSession], site_id: uuid.UUID) -> MatchSummary:
    """Match one site's software and update its findings, a batch of the software at a time (``_batches``).

    Each batch is committed by itself. A matching that stops midway (the worker was stopped) leaves the
    batches it wrote; the site's record (``SiteMatch``) is written last, so the next matching decides by
    the same last matching what is news, finds those batches as they are, and does the rest.
    """
    started = time.monotonic()
    memory.reset_peak()
    async with sessionmaker() as db:
        site = await db.get(Site, site_id)
        if site is None:  # deleted while the job waited
            log.info("match.skipped", site_id=str(site_id), reason="no such site")
            return MatchSummary(site_id, 0, 0, 0, 0, 0)
        previous = await db.get(SiteMatch, site_id)
        # Before a site has software, nothing it will have is news yet.
        baseline = previous is None or previous.software == 0
        known_feeds = None if previous is None or baseline else frozenset(previous.feeds)
        since = previous.matched_at if previous is not None else None
        identity = (previous is not None and previous.identity < IDENTITY_VERSION, since)
        before = await _feeds_with_data(db)
        # An entry changed while the last matching ran may have been read by it, or not.
        began = previous.matched_at - timedelta(milliseconds=previous.took_ms) if previous is not None else None
        entries = await _entries(db, site_id, began, site.noise_filter)
        owners = await _owners(db, site_id)
        imported = await db.scalar(
            select(func.max(Rapid7Detection.imported_at)).where(Rapid7Detection.site_id == site_id)
        )
        detected = set(await db.scalars(select(Rapid7Detection.cve_id).where(Rapid7Detection.site_id == site_id)))
        known = _Known()
        findings = new = resolved = news = batches = 0
        left: dict[str, int] = defaultdict(int)
        for batch in _batches(entries, await _weights(db, site_id, entries)):
            if len(known.asked["facts"]) > _KNOWN_LIMIT:
                known = _Known()
            matches = _evaluate(batch, await _statements(db, batch), await _kernel_rows(db, batch))
            await _learn(db, known, (vuln_id for _, vuln_id in matches))
            aged = await _out_of_window(db, batch, matches)
            matches = {
                pair: match
                for pair, match in matches.items()
                if pair[1] not in known.rejected
                and pair[1] in known.facts
                and pair not in aged
                and _worth_a_finding(match, known.facts.get(pair[1]))
            }
            await _confirm_by_rapid7(db, site_id, matches, owners)
            checked = await _left_to_rapid7(db, batch, matches, imported)
            serviced = await _fixed_in_service(db, matches, known)
            matches = {pair: match for pair, match in matches.items() if pair not in checked and pair not in serviced}
            await _rapid7_checks(db, known, (vuln_id for _, vuln_id in matches))
            written = await _write(
                db,
                site_id,
                batch,
                matches,
                known,
                known_feeds=known_feeds,
                left_out={**aged, **checked, **serviced},
                identity=identity,
                # As they are after this batch's data was read: a normalisation of all records since the
                # matching began makes what the batch found a correction.
                feeds=_settled(before, await _feeds_with_data(db)),
                detected=detected,
            )
            await db.commit()
            findings += len(matches)
            new, resolved, news = new + written[0], resolved + written[1], news + written[2]
            browsers = sum(1 for reason in aged.values() if reason == BROWSER_OUT_OF_WINDOW)
            left["browsers"] += browsers
            left["aged"] += len(aged) - browsers
            left["checked"] += len(checked)
            left["serviced"] += len(serviced)
            batches += 1
        resolved += await _resolve_removed(db, site_id)
        feeds = _settled(before, await _feeds_with_data(db))
        took_ms = int((time.monotonic() - started) * 1000)
        summary = MatchSummary(site_id, len(entries), findings, new, resolved, took_ms, news)
        values = {
            "matched_at": utcnow(),
            "software": summary.software,
            "findings": summary.findings,
            "new": new,
            "resolved": resolved,
            "took_ms": took_ms,
            "feeds": sorted(tag for tag in feeds.values() if tag is not None),
            "identity": IDENTITY_VERSION,
        }
        insert = pg_insert(SiteMatch).values(site_id=site_id, **values)
        await db.execute(insert.on_conflict_do_update(index_elements=[SiteMatch.site_id], set_=values))
        await db.commit()
    log.info(
        "match.finished",
        baseline=baseline,
        microsoft_out_of_window=left["aged"],
        browsers_out_of_window=left["browsers"],
        left_to_rapid7=left["checked"],
        fixed_in_service=left["serviced"],
        batches=batches,
        # The most the worker held while this site was matched (with what ran beside it): see ``core/memory.py``.
        peak_mib=memory.peak_mib(),
        **summary.as_dict(),
    )
    return summary


def distro_title(release: str) -> str:
    """``ubuntu:22.04`` → "Ubuntu 22.04"."""
    distro_id, _, version = release.partition(":")
    distro = BY_ID.get(distro_id)
    return f"{distro.title} {version}" if distro else release

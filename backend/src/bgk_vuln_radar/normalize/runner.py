"""Runs a feed's normaliser over its raw records.

Each source remembers the latest ingest run whose records are normalised
(``source_state.normalized_through``). A normalisation takes everything newer,
up to the latest *finished* run (records of a run still in progress wait for
the next one), so nothing is lost: not after a failed job, not after an update
that brings a normaliser for records already stored (those are all due, since
nothing was normalised yet). The worker (no internet access) runs it after each
ingest run with changes and checks every 15 minutes for anything left over;
``bgk-vuln-radar normalize`` does all records of a feed, e.g. after an
improvement. Each batch commits on its own: a crash loses at most one batch,
and running again is harmless.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any

import structlog
from sqlalchemy import Row, case, delete, func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.bulk import copy_rows, table_of, update_rows, upsert_rows
from bgk_vuln_radar.models import (
    DistroKernel,
    DistroPackage,
    EpssScore,
    EuvdEntry,
    ExploitdbEntry,
    ExploitdbEntryCve,
    IngestRun,
    KernelAffected,
    KevEntry,
    MetasploitModule,
    MetasploitModuleCve,
    MsrcStatus,
    NewsArticle,
    NewsArticleCve,
    NucleiTemplate,
    Rapid7Post,
    Rapid7PostCve,
    Rapid7Vulnerability,
    Rapid7VulnerabilityCve,
    RawRecord,
    SourceState,
    VulnAffected,
    Vulnerability,
    VulnMetric,
)
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.normalize.cve5 import FEED as CVE5_FEED
from bgk_vuln_radar.normalize.cve5 import Cve5Error, NormalizedCve, parse_cve5, parse_datetime
from bgk_vuln_radar.normalize.cvss import Metric, attack_vector, display_metric
from bgk_vuln_radar.normalize.nvd import FEED as NVD_FEED
from bgk_vuln_radar.normalize.nvd import REJECTED, NormalizedNvd, NvdError, parse_nvd
from bgk_vuln_radar.normalize.oval import (
    RPM_FEEDS,
    UBUNTU_FEED,
    OvalRecordError,
    rpm_rows,
    split_source_id,
    ubuntu_catalogue,
    ubuntu_rows,
)
from bgk_vuln_radar.normalize.simple import (
    RecordError,
    epss_row,
    euvd_rows,
    exploitdb_row,
    kev_row,
    metasploit_row,
    msrc_rows,
    msrc_status_row,
    news_article_row,
    nuclei_row,
    rapid7_check,
    rapid7_post_row,
    rapid7_row,
    wid_rows,
)
from bgk_vuln_radar.sources.bsi_wid import FEED as BSI_WID
from bgk_vuln_radar.sources.euvd import FEED as EUVD
from bgk_vuln_radar.sources.exploitdb import FEED as EXPLOITDB
from bgk_vuln_radar.sources.metasploit import FEED as METASPLOIT
from bgk_vuln_radar.sources.msrc import FEED as MSRC
from bgk_vuln_radar.sources.news import FEED as NEWS
from bgk_vuln_radar.sources.nuclei import FEED as NUCLEI
from bgk_vuln_radar.sources.rapid7_blog import FEED as RAPID7_BLOG
from bgk_vuln_radar.sources.rapid7_content import FEED as RAPID7_CONTENT

log = structlog.get_logger(__name__)

BATCH_SIZE = 1000
#: Raised when a normaliser reads stored records differently. The worker then normalises all
#: records of the feed again by itself; findings that brings are corrections, not news.
#: CVE List V5, 2: the fix named twice is a bound ("version" = "lessThan", Chrome's records), CPE
#: configurations name the systems they run on; 3: ranges written "9.0.0.M1 to 9.0.17" (Apache's older
#: records). Rapid7's content, 2: InsightVM's lists of unaffected CVEs are no checks (``rapid7_check``).
NORMALIZER_VERSIONS: dict[str, int] = {CVE5_FEED: 3, RAPID7_CONTENT: 2}


def normalizer_version(source: str) -> int:
    return NORMALIZER_VERSIONS.get(source, 1)


RawRow = Row[tuple[str, dict[str, Any], Any]]
#: Normalises one batch of raw records; returns the number of unusable records.
Normalizer = Callable[[AsyncSession, Sequence[RawRow]], Awaitable[int]]


@dataclass(frozen=True, slots=True)
class NormalizeSummary:
    source: str
    records: int
    problems: int

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _bad(source: str, source_id: str, error: Exception) -> None:
    log.warning("normalize.bad_record", source=source, source_id=source_id, error=str(error)[:500])


def display_columns(metrics: Sequence[Metric]) -> dict[str, Any]:
    """The ``vulnerability`` columns of the metric to show, chosen from all its metrics."""
    shown = display_metric(list(metrics))
    return {
        "cvss_score": shown.score if shown else None,
        "cvss_version": shown.version if shown else None,
        "cvss_vector": shown.vector if shown else None,
        "cvss_severity": shown.severity if shown else None,
        "cvss_provider": shown.provider if shown else None,
        "attack_vector": attack_vector(shown.vector) if shown else None,
    }


async def _cve5(db: AsyncSession, rows: Sequence[RawRow]) -> int:
    parsed: dict[str, NormalizedCve] = {}
    problems = 0
    for row in rows:
        try:
            cve = parse_cve5(row.payload)
        except Cve5Error as exc:
            _bad(CVE5_FEED, row.source_id, exc)
            problems += 1
            continue
        parsed[cve.id] = cve
    if not parsed:
        return problems

    ids = list(parsed)
    # The shown metric is chosen among all feeds' metrics: those of other feeds stay as they are.
    others = await _other_metrics(db, ids, CVE5_FEED)
    now = utcnow()
    vulns = [
        {**cve.vuln, **display_columns([*cve.metrics, *others[cve.id]]), "normalized_at": now}
        for cve in parsed.values()
    ]
    await upsert_rows(db, table_of(Vulnerability), vulns, key="id")
    await db.execute(delete(VulnMetric).where(VulnMetric.vuln_id.in_(ids), VulnMetric.feed == CVE5_FEED))
    await db.execute(delete(VulnAffected).where(VulnAffected.vuln_id.in_(ids), VulnAffected.feed == CVE5_FEED))
    metrics = [m for cve in parsed.values() for m in _metric_rows(cve.id, CVE5_FEED, cve.metrics)]
    await copy_rows(db, table_of(VulnMetric), metrics)
    await copy_rows(db, table_of(VulnAffected), [row for cve in parsed.values() for row in cve.affected])
    return problems


async def _other_metrics(db: AsyncSession, ids: list[str], feed: str) -> dict[str, list[Metric]]:
    """The metrics of other feeds than ``feed``: the shown one is chosen among all feeds' metrics."""
    others: dict[str, list[Metric]] = defaultdict(list)
    for m in await db.scalars(select(VulnMetric).where(VulnMetric.vuln_id.in_(ids), VulnMetric.feed != feed)):
        others[m.vuln_id].append(Metric(m.provider, m.version, m.score, m.severity, m.vector))
    return others


def _metric_rows(vuln_id: str, feed: str, metrics: Sequence[Metric]) -> list[dict[str, Any]]:
    return [
        {
            "vuln_id": vuln_id,
            "feed": feed,
            "provider": m.provider,
            "version": m.version,
            "score": m.score,
            "severity": m.severity,
            "vector": m.vector,
        }
        for m in metrics
    ]


async def _nvd(db: AsyncSession, rows: Sequence[RawRow]) -> int:
    parsed: dict[str, NormalizedNvd] = {}
    problems = 0
    for row in rows:
        try:
            record = parse_nvd(row.payload)
        except NvdError as exc:
            _bad(NVD_FEED, row.source_id, exc)
            problems += 1
            continue
        parsed[record.id] = record
    if not parsed:
        return problems

    ids = list(parsed)
    await _vulnerability_placeholders(db, {r.id: r.published for r in parsed.values() if r.status != REJECTED})
    known = set(await db.scalars(select(Vulnerability.id).where(Vulnerability.id.in_(ids))))
    records = [record for record in parsed.values() if record.id in known]
    others = await _other_metrics(db, ids, NVD_FEED)
    await db.execute(delete(VulnMetric).where(VulnMetric.vuln_id.in_(ids), VulnMetric.feed == NVD_FEED))
    await db.execute(delete(VulnAffected).where(VulnAffected.vuln_id.in_(ids), VulnAffected.feed == NVD_FEED))
    await copy_rows(db, table_of(VulnMetric), [m for r in records for m in _metric_rows(r.id, NVD_FEED, r.metrics)])
    await copy_rows(db, table_of(VulnAffected), [row for r in records for row in r.affected])
    shown = [{"id": r.id, "nvd_status": r.status, **display_columns([*r.metrics, *others[r.id]])} for r in records]
    await update_rows(db, table_of(Vulnerability), shown, key="id")
    return problems


async def _kev(db: AsyncSession, rows: Sequence[RawRow]) -> int:
    entries: dict[str, dict[str, Any]] = {}
    problems = 0
    for row in rows:
        try:
            entries[row.source_id] = kev_row(row.source_id, row.payload)
        except RecordError as exc:
            _bad("cisa_kev", row.source_id, exc)
            problems += 1
    if entries:
        stmt = pg_insert(KevEntry)
        await db.execute(
            stmt.on_conflict_do_update(
                index_elements=[KevEntry.cve_id],
                set_={column: stmt.excluded[column] for column in next(iter(entries.values())) if column != "cve_id"},
            ),
            list(entries.values()),
        )
    return problems


async def _epss(db: AsyncSession, rows: Sequence[RawRow]) -> int:
    scores: dict[str, dict[str, Any]] = {}
    problems = 0
    for row in rows:
        try:
            scores[row.source_id] = epss_row(row.source_id, row.payload, row.modified_at)
        except RecordError as exc:
            _bad("epss", row.source_id, exc)
            problems += 1
    if scores:
        stmt = pg_insert(EpssScore)
        changed = EpssScore.score != stmt.excluded.score
        await db.execute(
            stmt.on_conflict_do_update(
                index_elements=[EpssScore.cve_id],
                set_={
                    # The previous score moves along only when the score changes,
                    # not when just the percentile does.
                    "previous_score": case((changed, EpssScore.score), else_=EpssScore.previous_score),
                    "previous_scored_on": case((changed, EpssScore.scored_on), else_=EpssScore.previous_scored_on),
                    "score": stmt.excluded.score,
                    "percentile": stmt.excluded.percentile,
                    "scored_on": stmt.excluded.scored_on,
                },
            ),
            list(scores.values()),
        )
    return problems


async def _rapid7_content(db: AsyncSession, rows: Sequence[RawRow]) -> int:
    definitions: dict[str, dict[str, Any]] = {}
    names: list[dict[str, str]] = []
    lists: list[str] = []
    problems = 0
    for row in rows:
        try:
            definition, cves = rapid7_row(row.source_id, row.payload)
        except RecordError as exc:
            _bad(RAPID7_CONTENT, row.source_id, exc)
            problems += 1
            continue
        if not rapid7_check(row.source_id, cves):
            lists.append(row.source_id)
            continue
        definitions[row.source_id] = definition
        names += [{"cve_id": cve, "rapid7_id": row.source_id} for cve in cves]
    if lists:  # stored by the normaliser before; their CVEs go with them
        await db.execute(delete(Rapid7Vulnerability).where(Rapid7Vulnerability.id.in_(lists)))
    if definitions:
        await upsert_rows(db, table_of(Rapid7Vulnerability), list(definitions.values()), key="id")
        # A definition's CVEs are replaced as a whole: Rapid7 may drop one, too.
        await db.execute(delete(Rapid7VulnerabilityCve).where(Rapid7VulnerabilityCve.rapid7_id.in_(list(definitions))))
        await copy_rows(db, table_of(Rapid7VulnerabilityCve), names)
    return problems


async def _metasploit(db: AsyncSession, rows: Sequence[RawRow]) -> int:
    modules: dict[str, dict[str, Any]] = {}
    names: list[dict[str, str]] = []
    problems = 0
    for row in rows:
        try:
            module, cves = metasploit_row(row.source_id, row.payload)
        except RecordError as exc:
            _bad(METASPLOIT, row.source_id, exc)
            problems += 1
            continue
        modules[row.source_id] = module
        names += [{"cve_id": cve, "module": row.source_id} for cve in cves]
    if modules:
        await upsert_rows(db, table_of(MetasploitModule), list(modules.values()), key="fullname")
        # A module's CVEs are replaced as a whole: a reference may be corrected, too.
        await db.execute(delete(MetasploitModuleCve).where(MetasploitModuleCve.module.in_(list(modules))))
        await copy_rows(db, table_of(MetasploitModuleCve), names)
    return problems


async def _exploitdb(db: AsyncSession, rows: Sequence[RawRow]) -> int:
    entries: dict[int, dict[str, Any]] = {}
    names: list[dict[str, Any]] = []
    problems = 0
    for row in rows:
        try:
            entry, cves = exploitdb_row(row.source_id, row.payload)
        except RecordError as exc:
            _bad(EXPLOITDB, row.source_id, exc)
            problems += 1
            continue
        entries[entry["id"]] = entry
        names += [{"cve_id": cve, "exploit_id": entry["id"]} for cve in cves]
    if entries:
        await upsert_rows(db, table_of(ExploitdbEntry), list(entries.values()), key="id")
        # An entry's CVEs are replaced as a whole: OffSec corrects references, too.
        await db.execute(delete(ExploitdbEntryCve).where(ExploitdbEntryCve.exploit_id.in_(list(entries))))
        await copy_rows(db, table_of(ExploitdbEntryCve), names)
    return problems


async def _nuclei(db: AsyncSession, rows: Sequence[RawRow]) -> int:
    templates: dict[str, dict[str, Any]] = {}
    problems = 0
    for row in rows:
        try:
            templates[row.source_id] = nuclei_row(row.source_id, row.payload)
        except RecordError as exc:
            _bad(NUCLEI, row.source_id, exc)
            problems += 1
    if templates:
        await upsert_rows(db, table_of(NucleiTemplate), list(templates.values()), key="cve_id")
    return problems


async def _euvd(db: AsyncSession, rows: Sequence[RawRow]) -> int:
    entries: dict[str, dict[str, Any]] = {}
    problems = 0
    for row in rows:
        try:
            entries |= {entry["cve_id"]: entry for entry in euvd_rows(row.source_id, row.payload)}
        except RecordError as exc:
            _bad(EUVD, row.source_id, exc)
            problems += 1
    if entries:
        await upsert_rows(db, table_of(EuvdEntry), list(entries.values()), key="cve_id")
    return problems


async def _rapid7_blog(db: AsyncSession, rows: Sequence[RawRow]) -> int:
    posts: dict[str, dict[str, Any]] = {}
    names: list[dict[str, str]] = []
    problems = 0
    for row in rows:
        try:
            post, cves = rapid7_post_row(row.source_id, row.payload)
        except RecordError as exc:
            _bad(RAPID7_BLOG, row.source_id, exc)
            problems += 1
            continue
        posts[row.source_id] = post
        names += [{"cve_id": cve, "guid": row.source_id} for cve in cves]
    if posts:
        await upsert_rows(db, table_of(Rapid7Post), list(posts.values()), key="guid")
        await db.execute(delete(Rapid7PostCve).where(Rapid7PostCve.guid.in_(list(posts))))
        await copy_rows(db, table_of(Rapid7PostCve), names)
    return problems


async def _news(db: AsyncSession, rows: Sequence[RawRow]) -> int:
    articles: dict[uuid.UUID, dict[str, Any]] = {}
    names: list[dict[str, Any]] = []
    problems = 0
    for row in rows:
        try:
            article, cves = news_article_row(row.source_id, row.payload)
        except RecordError as exc:
            _bad(NEWS, row.source_id, exc)
            problems += 1
            continue
        articles[article["id"]] = article
        names += [{"article_id": article["id"], "cve_id": cve} for cve in cves]
    if articles:
        await upsert_rows(db, table_of(NewsArticle), list(articles.values()), key="id")
        await db.execute(delete(NewsArticleCve).where(NewsArticleCve.article_id.in_(list(articles))))
        await copy_rows(db, table_of(NewsArticleCve), names)
    return problems


async def _vulnerability_placeholders(db: AsyncSession, published: dict[str, datetime | None]) -> None:
    """Rows for CVEs a distribution or NVD names before the CVE list delivered them; its normalisation fills them in."""
    if not published:
        return
    now = utcnow()
    rows = [
        {"id": cve, "state": "published", "published_at": when, "updated_at": when, "normalized_at": now}
        for cve, when in published.items()
    ]
    await db.execute(pg_insert(Vulnerability).values(rows).on_conflict_do_nothing(index_elements=[Vulnerability.id]))


_BAD_PAYLOAD = (OvalRecordError, TypeError, ValueError, AttributeError, KeyError)


async def _ubuntu_oval(db: AsyncSession, rows: Sequence[RawRow]) -> int:
    affected: list[dict[str, Any]] = []
    kernels: list[dict[str, Any]] = []
    catalogues: dict[tuple[str, str], list[dict[str, Any]]] = {}
    cves: dict[str, list[str]] = defaultdict(list)  # release → CVEs whose rows are replaced
    published: dict[str, datetime | None] = {}
    problems = 0
    for row in rows:
        try:
            version, rest = split_source_id(row.source_id)
            release = f"ubuntu:{version}"
            if rest in ("packages", "kernels"):
                catalogues[(release, rest)] = ubuntu_catalogue(release, rest, row.payload)
                continue
            package_rows, kernel_rows = ubuntu_rows(release, row.payload)
        except _BAD_PAYLOAD as exc:
            _bad(UBUNTU_FEED, row.source_id, exc)
            problems += 1
            continue
        cves[release].append(rest)
        published.setdefault(rest, parse_datetime(row.payload.get("published")))
        affected += package_rows
        kernels += kernel_rows
    await _vulnerability_placeholders(db, published)
    for release, ids in cves.items():
        await db.execute(
            delete(VulnAffected).where(
                VulnAffected.vuln_id.in_(ids), VulnAffected.feed == UBUNTU_FEED, VulnAffected.origin == release
            )
        )
        await db.execute(
            delete(KernelAffected).where(KernelAffected.vuln_id.in_(ids), KernelAffected.release == release)
        )
    await copy_rows(db, table_of(VulnAffected), affected)
    await copy_rows(db, table_of(KernelAffected), kernels)
    for (release, kind), entries in catalogues.items():
        model: type[DistroPackage | DistroKernel] = DistroPackage if kind == "packages" else DistroKernel
        await db.execute(delete(model).where(model.release == release))
        await copy_rows(db, table_of(model), entries)
    return problems


async def _bsi_wid(db: AsyncSession, rows: Sequence[RawRow]) -> int:
    affected: list[dict[str, Any]] = []
    published: dict[str, datetime | None] = {}
    problems = 0
    for row in rows:
        try:
            found = wid_rows(row.source_id, row.payload)
        except _BAD_PAYLOAD as exc:
            _bad(BSI_WID, row.source_id, exc)
            problems += 1
            continue
        affected += found
        when = parse_datetime(row.payload.get("published"))
        for item in found:
            published.setdefault(item["vuln_id"], when)
    await _vulnerability_placeholders(db, published)
    # An advisory's rows are replaced as a whole.
    advisories = [row.source_id for row in rows]
    await db.execute(delete(VulnAffected).where(VulnAffected.feed == BSI_WID, VulnAffected.advisory.in_(advisories)))
    await copy_rows(db, table_of(VulnAffected), affected)
    return problems


async def _msrc(db: AsyncSession, rows: Sequence[RawRow]) -> int:
    affected: list[dict[str, Any]] = []
    statuses: list[dict[str, Any]] = []
    cves: dict[str, datetime | None] = {}
    problems = 0
    for row in rows:
        try:
            affected += msrc_rows(row.source_id, row.payload)
            status = msrc_status_row(row.source_id, row.payload)
        except _BAD_PAYLOAD as exc:
            _bad(MSRC, row.source_id, exc)
            problems += 1
            continue
        if status is not None:
            statuses.append(status)
        cves[row.source_id] = None  # the CVE list tells when it was published
    await _vulnerability_placeholders(db, cves)
    # A CVE's rows are replaced as a whole; its status is the latest document's.
    await db.execute(delete(VulnAffected).where(VulnAffected.feed == MSRC, VulnAffected.vuln_id.in_(list(cves))))
    await copy_rows(db, table_of(VulnAffected), affected)
    if statuses:
        await upsert_rows(db, table_of(MsrcStatus), statuses, key="cve_id")
    return problems


def _rpm_oval(feed: str) -> Normalizer:
    distro = RPM_FEEDS[feed]

    async def normalize_advisories(db: AsyncSession, rows: Sequence[RawRow]) -> int:
        affected: list[dict[str, Any]] = []
        advisories: dict[str, list[str]] = defaultdict(list)  # release → advisories whose rows are replaced
        problems = 0
        for row in rows:
            try:
                major, advisory = split_source_id(row.source_id)
                release = f"{distro}:{major}"
                affected += rpm_rows(feed, release, row.payload)
            except _BAD_PAYLOAD as exc:
                _bad(feed, row.source_id, exc)
                problems += 1
                continue
            advisories[release].append(advisory)
        await _vulnerability_placeholders(db, dict.fromkeys(sorted({r["vuln_id"] for r in affected})))
        for release, ids in advisories.items():
            await db.execute(
                delete(VulnAffected).where(
                    VulnAffected.feed == feed, VulnAffected.advisory.in_(ids), VulnAffected.origin == release
                )
            )
        await copy_rows(db, table_of(VulnAffected), affected)
        return problems

    return normalize_advisories


NORMALIZERS: dict[str, Normalizer] = {
    CVE5_FEED: _cve5,
    "cisa_kev": _kev,
    "epss": _epss,
    UBUNTU_FEED: _ubuntu_oval,
    **{feed: _rpm_oval(feed) for feed in RPM_FEEDS},
    RAPID7_CONTENT: _rapid7_content,
    METASPLOIT: _metasploit,
    RAPID7_BLOG: _rapid7_blog,
    NEWS: _news,
    NUCLEI: _nuclei,
    EXPLOITDB: _exploitdb,
    EUVD: _euvd,
    NVD_FEED: _nvd,
    BSI_WID: _bsi_wid,
    MSRC: _msrc,
}


async def _mark_full_run(sessionmaker: async_sessionmaker[AsyncSession], source: str, *, done: bool) -> None:
    """Count a normalisation of all records of ``source`` in its generation: odd from its start until it is
    done, also when it stops short; then the next even one. Matchings take what it brings for corrections,
    not news (``matching/engine.py``). With its start comes the normaliser's version: no second one is
    queued meanwhile.
    """
    generation = SourceState.generation
    values: dict[str, Any] = (
        {"generation": generation + 2 - generation % 2}
        if done
        else {"generation": generation + 1 - generation % 2, "normalizer_version": normalizer_version(source)}
    )
    async with sessionmaker() as db:
        await db.execute(pg_insert(SourceState).values(name=source).on_conflict_do_nothing())
        await db.execute(update(SourceState).where(SourceState.name == source).values(**values))
        await db.commit()


async def _latest_finished_run(db: AsyncSession, source: str) -> int | None:
    """The latest successful ingest run of ``source`` that stored new or changed records."""
    return await db.scalar(
        select(func.max(IngestRun.id)).where(
            IngestRun.source == source, IngestRun.status == "success", IngestRun.records_changed > 0
        )
    )


async def outdated(db: AsyncSession, source: str) -> bool:
    """Whether the records of ``source`` were normalised by an older normaliser than the code's."""
    state = await db.execute(
        select(SourceState.normalized_through, SourceState.normalizer_version).where(SourceState.name == source)
    )
    row = state.first()
    return (
        row is not None and row.normalized_through is not None and row.normalizer_version < normalizer_version(source)
    )


async def unfinished(db: AsyncSession, source: str) -> bool:
    """Whether all records of ``source`` are due to be normalised again: an update improved the normaliser,
    or such a normalisation stopped short (a failed job, a worker stopped by an update)."""
    state = await db.execute(
        select(SourceState.normalized_through, SourceState.normalizer_version, SourceState.generation).where(
            SourceState.name == source
        )
    )
    row = state.first()
    return (
        row is not None
        and row.normalized_through is not None
        and (row.normalizer_version < normalizer_version(source) or row.generation % 2 == 1)
    )


async def pending(db: AsyncSession, source: str) -> bool:
    """Whether ``source`` has stored records that are not normalised yet.

    Before the feed's first normalisation, records of a run still in progress or
    stopped short do not count: the first load waits for its end (NVD's walk of two
    hours, resumed after a failure). Normalised in part, its first part would be
    baseline and the rest news.
    """
    latest = await _latest_finished_run(db, source)
    through = await db.scalar(select(SourceState.normalized_through).where(SourceState.name == source))
    if through is None:
        # Records without a run count: their runs were pruned (an update brings the normaliser for them).
        return latest is not None or bool(
            await db.scalar(
                select(RawRecord.source_id).where(RawRecord.source == source, RawRecord.run_id.is_(None)).limit(1)
            )
        )
    return latest is not None and latest > through


async def normalize(
    sessionmaker: async_sessionmaker[AsyncSession],
    source: str,
    *,
    everything: bool = False,
    batch_size: int = BATCH_SIZE,
) -> NormalizeSummary:
    """Normalise what is new for ``source`` since the last time, or ``everything``: also when all records are
    due again (``unfinished``), so that no record has the improved normaliser's reading before that starts."""
    normalizer = NORMALIZERS[source]
    async with sessionmaker() as db:
        target = await _latest_finished_run(db, source)
        through = await db.scalar(select(SourceState.normalized_through).where(SourceState.name == source))
        again = await unfinished(db, source)
    if everything or through is None or again:
        since = None  # all records, also those whose run was pruned (run_id NULL)
    elif target is None or target <= through:
        return NormalizeSummary(source, 0, 0)
    else:
        since = through
    if since is None:
        await _mark_full_run(sessionmaker, source, done=False)

    last = ""
    records = problems = 0
    while True:
        async with sessionmaker() as db:
            query = (
                select(RawRecord.source_id, RawRecord.payload, RawRecord.modified_at)
                .where(RawRecord.source == source, RawRecord.source_id > last)
                .order_by(RawRecord.source_id)
                .limit(batch_size)
            )
            if since is not None and target is not None:
                query = query.where(RawRecord.run_id > since, RawRecord.run_id <= target)
            rows = (await db.execute(query)).all()
            if not rows:
                break
            problems += await normalizer(db, rows)
            await db.commit()
        records += len(rows)
        last = rows[-1].source_id
    # After a full pass without any finished run (all pruned), 0 still says "done".
    done = target if target is not None else (0 if since is None else None)
    if done is not None:
        async with sessionmaker() as db:
            await db.execute(
                update(SourceState)
                .where(SourceState.name == source)
                .values(normalized_through=func.greatest(func.coalesce(SourceState.normalized_through, 0), done))
            )
            await db.commit()
    if since is None:
        await _mark_full_run(sessionmaker, source, done=True)
    summary = NormalizeSummary(source, records, problems)
    log.info("normalize.finished", since=since, through=target, **summary.as_dict())
    return summary

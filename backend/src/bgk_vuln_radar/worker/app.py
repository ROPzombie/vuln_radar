"""Task definitions, schedules and the worker entry point.

Queues, and the container that works each of them:

- ``ingest``, ``notify``: ``worker-egress``, the only container with internet
  access. It handles feed data, the Rapid7 download and the mails (it may
  reach the SMTP relay) only.
- ``maintenance``, ``import``, ``match`` (later also ``score``): ``worker``,
  which has no internet access. Uploaded files and Rapid7 exports are parsed
  there, feed records are normalised and software is matched there, so a
  parser bug cannot be used to send data out.

Matching follows every change of its inputs: a normalisation that changed
vulnerability data, a Rapid7 import, and a site's mapping rules. Each site is
matched by a job of its own; one matching runs at a time, and one per site
waits at most: a burst of feed updates leads to a single run after it. A site
whose matching fails is tried again behind the sites that wait, and given up
after a few attempts, so it cannot keep the others from theirs (until
2026-12-09 one job matched all sites in turn, and a site that killed the
worker starved the sites after it). Each site's review queue (unmapped
software names, CVEs Rapid7 finds that the radar does not) is refreshed after
its matching; the product names it needs are rebuilt after each change of the
CVE list.

Periodic jobs are deferred by whichever worker runs; Procrastinate makes sure
each schedule fires once. Each source has a queueing lock (no pile-up of
waiting runs) and a lock (never two runs at the same time).
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import httpx
import procrastinate
import structlog
from procrastinate.exceptions import AlreadyEnqueued, UniqueViolation
from procrastinate.jobs import Job, Status
from procrastinate.retry import RetryDecision
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from bgk_vuln_radar.auth.sessions import delete_expired
from bgk_vuln_radar.core.db import create_engine, create_sessionmaker
from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.identity.index import NAMING_FEEDS, ensure_product_names, maintain_product_names
from bgk_vuln_radar.identity.resolve import IDENTITY_VERSION
from bgk_vuln_radar.identity.review import refresh_review
from bgk_vuln_radar.inventory import runs as rapid7_runs
from bgk_vuln_radar.matching.engine import match_site
from bgk_vuln_radar.matching.health import overdue
from bgk_vuln_radar.models import IngestRun, Site
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.normalize.runner import NORMALIZERS, normalize, pending, unfinished
from bgk_vuln_radar.notify import teams
from bgk_vuln_radar.notify.news import send_news
from bgk_vuln_radar.notify.send import MailFailed, is_digest_hour, send_alerts, send_digests
from bgk_vuln_radar.notify.teams import TeamsFailed
from bgk_vuln_radar.sources.health import all_health
from bgk_vuln_radar.sources.http import create_feed_http_client
from bgk_vuln_radar.sources.registry import CONNECTORS
from bgk_vuln_radar.sources.runner import release_source, run_connector
from bgk_vuln_radar.triage import end_expired_acceptances

log = structlog.get_logger(__name__)

TASK_INGEST = "radar.ingest_source"
TASK_NORMALIZE = "radar.normalize"
TASK_RAPID7_FETCH = "radar.rapid7_fetch"
TASK_RAPID7_IMPORT = "radar.rapid7_import"
TASK_MATCH = "radar.match"
TASK_DIGEST = "radar.digest"
TASK_ALERTS = "radar.alerts"
TASK_NEWS_MAIL = "radar.news_mail"
#: Matchings never overlap: two runs of one site would write the same findings.
MATCH_LOCK = "match"
#: Download and import of the Rapid7 export never overlap (they share the staging volume).
RAPID7_LOCK = "rapid7"
EGRESS_QUEUES = ("ingest", "notify")
INTERNAL_QUEUES = ("maintenance", "import", "match")
#: Run history (and the problems it recorded) is kept this long.
RUN_RETENTION = timedelta(days=90)
#: A worker sends a heartbeat every 10 seconds; one silent for this long is dead
#: and its jobs go back to the queue. Procrastinate's default (30 s) would count
#: a worker that is busy for a moment as dead.
STALLED_AFTER_SECONDS = 120


@dataclass(frozen=True, slots=True)
class WorkerResources:
    """Connections a worker process shares between its jobs."""

    settings: Settings
    engine: AsyncEngine
    sessionmaker: async_sessionmaker[AsyncSession]
    feed_http: httpx.AsyncClient

    @classmethod
    def create(cls, settings: Settings) -> WorkerResources:
        engine = create_engine(settings, application_name="bgk-vuln-radar-worker")
        return cls(settings, engine, create_sessionmaker(engine), create_feed_http_client(settings.http_user_agent))

    async def aclose(self) -> None:
        await self.feed_http.aclose()
        await self.engine.dispose()


#: Retries of feed runs, normalisations and matchings: after 1, 5 and 9 minutes, then the schedule
#: takes over. (Exponential waits of 60 s grew to 60 hours by the third attempt, and the waiting job's
#: queueing lock kept "Run now" and the schedule out all that time.)
RETRY = procrastinate.RetryStrategy(max_attempts=3, wait=60, linear_wait=240)
#: How often a job is queued again after its worker died in the middle of it (``recover_stalled_jobs``).
#: A job that kills its worker each time, by the memory it needs, would otherwise do so without end: the
#: matching of one site did 308 times in nine days until 2026-12-09. The jobs beside it die with it, so
#: they get more tries than a site's matching, which is the job that grows with the data.
MAX_REQUEUES = 5
MATCH_REQUEUES = 2


class RetryBehind(procrastinate.BaseRetryStrategy):
    """``RETRY``, behind the jobs of the same lock that wait. Procrastinate runs a lock's jobs in the
    order they were queued and does not pass one that waits for its retry: a site whose matching fails
    would hold up every site after it for a quarter of an hour. With a lower priority it lets them pass."""

    def get_retry_decision(self, *, exception: BaseException, job: Job) -> RetryDecision | None:
        decision = RETRY.get_retry_decision(exception=exception, job=job)
        if decision is None:
            return None
        return RetryDecision(retry_at=decision.retry_at, priority=job.priority - 1)


def _short(exc: BaseException) -> str:
    """The cause in one line, ahead of the traceback in the log: "UndefinedColumn: column … does not exist"."""
    cause = exc.__cause__ or exc
    return f"{type(cause).__name__}: {str(cause).splitlines()[0] if str(cause) else ''}"[:300]


def ingest_lock(source: str) -> str:
    return f"ingest:{source}"


def _normalize_lock(source: str) -> str:
    return f"normalize:{source}"


def build_app(settings: Settings, resources: WorkerResources | None = None) -> procrastinate.App:
    """The job queue app. Without ``resources`` it can only defer jobs (api process)."""
    app = procrastinate.App(
        connector=procrastinate.PsycopgConnector(
            conninfo=settings.libpq_conninfo,
            min_size=1,
            max_size=4,
            kwargs={"application_name": "bgk-vuln-radar-jobs"},
        )
    )

    def need() -> WorkerResources:
        if resources is None:
            raise RuntimeError("jobs run in worker processes only")
        return resources

    # ``timestamp`` comes first: periodic jobs pass it, manually queued ones do not.
    @app.task(
        name=TASK_INGEST,
        queue="ingest",
        pass_context=True,
        retry=RETRY,
    )
    async def ingest_source(
        context: procrastinate.JobContext, timestamp: int | None = None, *, source: str
    ) -> dict[str, Any]:
        res = need()
        connector = CONNECTORS[source]()
        summary = await run_connector(connector, res.sessionmaker, res.feed_http, res.settings, job_id=context.job.id)
        if summary.status == "success" and summary.records_changed and source in NORMALIZERS:
            await defer_normalize(app, source)
        return summary.as_dict()

    @app.task(name=TASK_NORMALIZE, queue="match", retry=RETRY)
    async def normalize_source(*, source: str, everything: bool = False) -> dict[str, Any]:
        """Turn the new raw records of a feed (or all of them) into vulnerability data (no internet access)."""
        res = need()
        summary = await normalize(res.sessionmaker, source, everything=everything)
        if summary.records:
            if source in NAMING_FEEDS:  # new products at once, the full rebuild every few hours
                await maintain_product_names(res.sessionmaker, since=utcnow() - timedelta(hours=3))
            await defer_match(app)
        return summary.as_dict()

    @app.task(name=TASK_MATCH, queue="match", retry=RetryBehind())
    async def match(*, site: str | None = None) -> list[dict[str, Any]]:
        """Match the software of one site and update its findings (no internet access). Without a site: queue
        a matching of each site (``defer_match``); one that waits already takes the latest data when it runs."""
        res = need()
        if site is None:
            async with res.sessionmaker() as db:
                sites = list(await db.scalars(select(Site.id).order_by(Site.slug)))
            for site_id in sites:
                await defer_match(app, site_id)
            return []
        await ensure_product_names(res.sessionmaker, IDENTITY_VERSION)
        site_id = uuid.UUID(site)
        try:
            summary = await match_site(res.sessionmaker, site_id)
        except Exception as exc:
            log.exception("match.failed", site_id=site, error=_short(exc))
            raise
        try:
            await refresh_review(res.sessionmaker, site_id)
        except Exception as exc:  # the findings stand; the queue waits for the next matching
            log.exception("identity.review_failed", site_id=site, error=_short(exc))
        if summary.news:
            await defer_alerts(app)
        return [summary.as_dict()]

    # A safety net after the daily Rapid7 import, should a triggered matching have failed.
    @app.periodic(cron="30 5 * * *", periodic_id="match-all")
    @app.task(name="radar.match_daily", queue="maintenance", queueing_lock="match-daily")
    async def match_daily(timestamp: int) -> None:
        await defer_match(app)

    @app.periodic(cron="*/15 * * * *", periodic_id="normalize-pending")
    @app.task(name="radar.normalize_pending", queue="maintenance", queueing_lock="normalize-pending")
    async def normalize_pending(timestamp: int) -> None:
        """Queue what is left over: after a failed job, or records an update's new normaliser has not seen;
        and all records of a feed whose normaliser an update improved, or whose normalisation of all records
        stopped short. The job decides when it runs whether all are due (``normalize``): a second one queued
        while the first runs finds them done."""
        res = need()
        async with res.sessionmaker() as db:
            due = [source for source in NORMALIZERS if await unfinished(db, source) or await pending(db, source)]
        for source in due:
            await defer_normalize(app, source)

    for connector in CONNECTORS.values():
        app.periodic(
            cron=connector.schedule,
            periodic_id=ingest_lock(connector.name),
            task_kwargs={"source": connector.name},
            queueing_lock=ingest_lock(connector.name),
            lock=ingest_lock(connector.name),
        )(ingest_source)

    # 05:00 and 06:00 UTC on weekdays: one of them is 07:00 in Berlin, in summer and in winter.
    @app.periodic(cron="0 5,6 * * 1-5", periodic_id="digest")
    @app.task(name=TASK_DIGEST, queue="notify", queueing_lock="digest", lock="digest", retry=RETRY)
    async def digest(timestamp: int | None = None) -> list[dict[str, Any]]:
        """The weekday digest of each site and team that has recipients, and each site's digest card in Teams
        (worker-egress: the relay, the webhook). One channel's failure does not keep the other from its turn."""
        if timestamp is not None and not is_digest_hour(timestamp):
            return []
        res = need()
        now = utcnow()
        done: list[dict[str, Any]] = []
        failures: list[Exception] = []
        try:
            done += await send_digests(res.sessionmaker, res.settings, now)
        except MailFailed as exc:
            failures.append(exc)
        try:
            done += await teams.send_digests(res.sessionmaker, res.settings, res.feed_http, now)
        except TeamsFailed as exc:
            failures.append(exc)
        if failures:
            raise failures[0]
        return done

    # After each matching that found news, and every quarter of an hour in case that one failed.
    @app.periodic(cron="*/15 * * * *", periodic_id="alerts")
    @app.task(name=TASK_ALERTS, queue="notify", queueing_lock="alerts", lock="alerts", retry=RETRY)
    async def alerts(timestamp: int | None = None) -> int:
        """Mail new P1 findings to those who want them, and post them to Teams (worker-egress: the relay, the
        webhook); returns the mails and cards sent."""
        res = need()
        now = utcnow()
        sent = 0
        failures: list[Exception] = []
        try:
            sent += await send_alerts(res.sessionmaker, res.settings, now)
        except MailFailed as exc:
            failures.append(exc)
        try:
            sent += await teams.send_alerts(res.sessionmaker, res.settings, res.feed_http, now)
        except TeamsFailed as exc:
            failures.append(exc)
        if failures:
            raise failures[0]
        return sent

    # 03:00 and 04:00 UTC: one of them is 05:00 in Berlin, in summer and in winter.
    # After the press was read (:40) and normalised: what is new among the board's announcements, to those
    # who asked for it. Within the mail hours only (weekdays, by day); the rest waits for the next of them.
    @app.periodic(cron="5 * * * *", periodic_id="news-mail")
    @app.task(name=TASK_NEWS_MAIL, queue="notify", queueing_lock="news-mail", lock="news-mail", retry=RETRY)
    async def news_mail(timestamp: int | None = None) -> dict[str, Any]:
        """The mail about new announcements of the news board (worker-egress: the relay)."""
        del timestamp
        res = need()
        return await send_news(res.sessionmaker, res.settings, utcnow())

    @app.periodic(cron="0 3,4 * * *", periodic_id="rapid7")
    @app.task(name=TASK_RAPID7_FETCH, queue="ingest", lock=RAPID7_LOCK, queueing_lock="rapid7-fetch")
    async def rapid7_fetch(timestamp: int | None = None, *, trigger: str = "schedule") -> None:
        """Download the Rapid7 export (worker-egress), then queue its import on the worker."""
        if timestamp is not None and not rapid7_runs.is_import_hour(timestamp):
            return
        res = need()
        run_id = await rapid7_runs.fetch(res.settings, res.sessionmaker, trigger)
        if run_id is not None:
            await app.configure_task(TASK_RAPID7_IMPORT, queue="import", lock=RAPID7_LOCK).defer_async(run_id=run_id)

    @app.task(name=TASK_RAPID7_IMPORT, queue="import", lock=RAPID7_LOCK)
    async def rapid7_import(*, run_id: int) -> None:
        """Aggregate a downloaded Rapid7 export into each site's software (no internet access)."""
        res = need()
        await rapid7_runs.import_files(res.settings, res.sessionmaker, run_id)
        await defer_match(app)

    @app.periodic(cron="*/15 * * * *", periodic_id="cleanup")
    @app.task(name="radar.cleanup", queue="maintenance", queueing_lock="cleanup")
    async def cleanup(timestamp: int) -> None:
        res = need()
        async with res.sessionmaker() as db:
            await delete_expired(db, res.settings)
            await db.commit()

    @app.periodic(cron="*/15 * * * *", periodic_id="source-health")
    @app.task(name="radar.check_source_health", queue="maintenance", queueing_lock="source-health")
    async def check_source_health(timestamp: int) -> None:
        """Log unhealthy sources as warnings (alerting picks them up from the log)."""
        res = need()
        async with res.sessionmaker() as db:
            healths = await all_health(db, list(CONNECTORS.values()), utcnow())
        for health in healths:
            if health.status in ("stale", "failing") or health.anomaly:
                log.warning(
                    "source.unhealthy",
                    source=health.name,
                    status=health.status,
                    anomaly=health.anomaly,
                    last_success_at=health.last_success_at.isoformat() if health.last_success_at else None,
                    last_error=health.last_error,
                )

    @app.periodic(cron="*/15 * * * *", periodic_id="matching-health")
    @app.task(name="radar.check_matching", queue="maintenance", queueing_lock="matching-health")
    async def check_matching(timestamp: int) -> None:
        """Log the sites whose matching is overdue as a warning (``matching/health.py``)."""
        res = need()
        async with res.sessionmaker() as db:
            late = await overdue(db, utcnow())
        if late:
            matched = [site.matched_at for site in late if site.matched_at is not None]
            log.warning(
                "match.overdue",
                sites=[site.slug for site in late],
                oldest=min(matched).isoformat() if matched else None,
            )

    @app.periodic(cron="*/5 * * * *", periodic_id="recover-stalled-jobs")
    @app.task(name="radar.recover_stalled_jobs", queue="maintenance", queueing_lock="recover-stalled-jobs")
    async def recover_stalled_jobs(timestamp: int) -> None:
        """Requeue the jobs of workers that died, e.g. stopped by an update in the middle of a job.

        Such a job stays "doing" and keeps its lock, and with it every later job
        of the same lock waits: the hourly runs of a feed, for one. The feed run
        or Rapid7 download the job was doing is marked interrupted, and a feed
        run's source is freed at once instead of when its lease runs out.

        A job that was queued again ``MAX_REQUEUES`` times (a site's matching:
        ``MATCH_REQUEUES``) is given up and logged as an error: it is the likely
        reason its worker dies. Whatever queues such a job queues the next one.
        """
        res = need()
        for job in await app.job_manager.get_stalled_jobs(seconds_since_heartbeat=STALLED_AFTER_SECONDS):
            source = job.task_kwargs.get("source")
            async with res.sessionmaker() as db:
                if job.task_name == TASK_INGEST and isinstance(source, str) and job.id is not None:
                    await release_source(db, source, job.id)
                elif job.task_name == TASK_RAPID7_FETCH:
                    await rapid7_runs.interrupt_download(db)
                await db.commit()
            matching = job.task_name == TASK_MATCH
            if job.attempts >= (MATCH_REQUEUES if matching else MAX_REQUEUES):
                await app.job_manager.finish_job(job, status=Status.FAILED, delete_job=False)
                log.error(
                    "job.abandoned",
                    job_id=job.id,
                    task=job.task_name,
                    args=job.task_kwargs,
                    died=job.attempts + 1,
                    hint="its worker died every time it ran: out of memory? (DEPLOYMENT.md, Troubleshooting)",
                )
                continue
            try:
                # A matching goes behind the others that wait, like one that failed (``RetryBehind``).
                await app.job_manager.retry_job(job, priority=job.priority - 1 if matching else None)
                outcome = "requeued"
            except UniqueViolation:
                # The same work already waits in the queue (its queueing lock).
                await app.job_manager.finish_job(job, status=Status.FAILED, delete_job=False)
                outcome = "failed, the same job is already waiting"
            log.warning("job.stalled", job_id=job.id, task=job.task_name, lock=job.lock, outcome=outcome)

    @app.periodic(cron="30 3 * * *", periodic_id="prune-runs")
    @app.task(name="radar.prune_runs", queue="maintenance", queueing_lock="prune-runs")
    async def prune_runs(timestamp: int) -> None:
        res = need()
        async with res.sessionmaker() as db:
            await db.execute(delete(IngestRun).where(IngestRun.started_at < utcnow() - RUN_RETENTION))
            await db.commit()

    # Before the digest at 07:00 in Berlin, which names the findings whose risk acceptance ran out.
    @app.periodic(cron="0 4 * * *", periodic_id="review-acceptances")
    @app.task(name="radar.review_acceptances", queue="maintenance", queueing_lock="review-acceptances")
    async def review_acceptances(timestamp: int) -> int:
        return await end_expired_acceptances(need().sessionmaker, utcnow())

    return app


async def _defer_now(
    app: procrastinate.App, task: str, queue: str, lock: str | None, queueing: str, **kwargs: Any
) -> bool:
    """Queue ``task`` now; a job of the same queueing lock that waits for a retry is moved to now.

    Without the move, a job waiting hours for its retry holds the queueing lock, and every later
    request finds it taken: the release of 2026-10-26 found a matching waiting 60 hours that way.

    Returns:
        False if such a job was already queued for now.
    """
    try:
        await app.configure_task(task, queue=queue, lock=lock, queueing_lock=queueing).defer_async(**kwargs)
    except AlreadyEnqueued:
        moved = await app.connector.execute_query_all_async(
            "UPDATE procrastinate_jobs SET scheduled_at = now() "
            "WHERE queueing_lock = %(lock)s AND status = 'todo' AND scheduled_at > now() RETURNING id",
            lock=queueing,
        )
        return bool(moved)
    return True


async def defer_ingest(app: procrastinate.App, source: str) -> bool:
    """Queue a run of ``source`` now; a run that waits for later (a retry) is moved to now.

    Returns:
        False if a run is already queued for now.
    """
    lock = ingest_lock(source)
    return await _defer_now(app, TASK_INGEST, "ingest", lock, lock, source=source)


async def defer_normalize(app: procrastinate.App, source: str, *, everything: bool = False) -> bool:
    """Queue the normalisation of the new records of ``source`` (or all of them).

    A job that is already waiting takes new records along when it runs, so a
    second one is not queued (one waiting for a retry is moved to now). The
    lock keeps two normalisations of one feed from running at once: they would
    replace the same rows side by side.

    Returns:
        False if such a job was already waiting.
    """
    lock = _normalize_lock(source)
    queueing = f"{lock}:all" if everything else lock
    return await _defer_now(app, TASK_NORMALIZE, "match", lock, queueing, source=source, everything=everything)


async def defer_match(app: procrastinate.App, site: uuid.UUID | None = None) -> bool:
    """Queue a matching of one site's software, or of all sites; one waiting for a retry is moved to now.

    The matching of all sites is a job that queues one per site and takes no lock: it need not wait for
    the matching that runs, and a site whose matching waits already is not queued twice.

    Returns:
        False if the same matching was already waiting (it takes the latest data when it runs).
    """
    if site is None:
        return await _defer_now(app, TASK_MATCH, "match", None, f"{MATCH_LOCK}:all")
    return await _defer_now(app, TASK_MATCH, "match", MATCH_LOCK, f"{MATCH_LOCK}:{site}", site=str(site))


async def defer_alerts(app: procrastinate.App) -> bool:
    """Queue the P1 mails now (worker-egress)."""
    return await _defer_now(app, TASK_ALERTS, "notify", "alerts", "alerts")


async def defer_rapid7(app: procrastinate.App, trigger: str) -> bool:
    """Queue a Rapid7 import now.

    Returns:
        False if one is already waiting in the queue.
    """
    try:
        await app.configure_task(
            TASK_RAPID7_FETCH, queue="ingest", lock=RAPID7_LOCK, queueing_lock="rapid7-fetch"
        ).defer_async(trigger=trigger)
    except AlreadyEnqueued:
        return False
    return True


async def run_worker(settings: Settings, queues: Sequence[str], *, concurrency: int = 2) -> None:
    """Work ``queues`` until SIGINT/SIGTERM."""
    resources = WorkerResources.create(settings)
    app = build_app(settings, resources)
    try:
        async with app.open_async():
            await app.run_worker_async(
                queues=list(queues),
                concurrency=concurrency,
                install_signal_handlers=True,
                stalled_worker_timeout=STALLED_AFTER_SECONDS,
            )
    finally:
        await resources.aclose()

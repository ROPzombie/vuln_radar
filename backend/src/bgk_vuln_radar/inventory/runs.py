"""A Rapid7 import run: download on worker-egress, aggregation on the worker.

The two stages share the staging volume and the job lock ``rapid7``, so a new
download never starts while files of the last one are still being read.
"""

from __future__ import annotations

import asyncio
import shutil
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import structlog
from pyr7ivm.export import BulkExport
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.inventory.rapid7 import (
    ASSET_PREFIX,
    SOFTWARE_PREFIX,
    Aggregate,
    Machines,
    Selection,
    aggregate,
    download,
    read_installations,
    read_machines,
    run_dir,
    table_files,
)
from bgk_vuln_radar.inventory.store import load_exposure_groups, load_selections, store_catalog, store_stack
from bgk_vuln_radar.models import Rapid7Run
from bgk_vuln_radar.models.base import utcnow

log = structlog.get_logger(__name__)

#: The daily run starts at 05:00 local time, before the 07:00 digest.
IMPORT_HOUR = 5
LOCAL_TIME = ZoneInfo("Europe/Berlin")
#: A run still "running" after this long was interrupted (e.g. a container restart).
STALE_AFTER = timedelta(hours=6)


def is_import_hour(timestamp: int) -> bool:
    """Whether a periodic trigger at ``timestamp`` (UTC seconds) is 05:00 in Berlin.

    The schedule fires at 03:00 and 04:00 UTC, one of which is 05:00 in Berlin
    in summer and the other in winter.
    """
    return datetime.fromtimestamp(timestamp, LOCAL_TIME).hour == IMPORT_HOUR


def _describe(exc: BaseException) -> str:
    # pyR7ivm keeps the key and the presigned download links out of its messages.
    return f"{type(exc).__name__}: {exc}"[:1000]


def _clear_staging(staging: Path, keep: Path) -> None:
    """Remove the folders of earlier runs that never got imported (e.g. after a crash)."""
    if staging.is_dir():
        for child in staging.iterdir():
            if child.is_dir() and child.name.startswith("run-") and child != keep:
                shutil.rmtree(child, ignore_errors=True)


async def _finish(sessionmaker: async_sessionmaker[AsyncSession], run_id: int, status: str, message: str) -> None:
    async with sessionmaker() as db:
        await db.execute(
            update(Rapid7Run).where(Rapid7Run.id == run_id).values(status=status, finished_at=utcnow(), message=message)
        )
        await db.commit()


async def fetch(
    settings: Settings,
    sessionmaker: async_sessionmaker[AsyncSession],
    trigger: str,
    *,
    client: Callable[..., BulkExport] = BulkExport,
) -> int | None:
    """Stage 1: start a run and download the export files.

    Returns:
        The run to import, or ``None`` if the download failed (the run says why).
    """
    now = utcnow()
    async with sessionmaker() as db:
        await db.execute(
            update(Rapid7Run)
            .where(Rapid7Run.status == "running", Rapid7Run.started_at < now - STALE_AFTER)
            .values(status="failed", finished_at=now, message="interrupted")
        )
        run = Rapid7Run(trigger=trigger[:200], started_at=now)
        db.add(run)
        await db.commit()
        run_id = run.id
    directory = run_dir(settings.rapid7_staging_dir, run_id)
    _clear_staging(settings.rapid7_staging_dir, keep=directory)
    log.info("rapid7.fetch_started", run_id=run_id, trigger=trigger)
    try:
        if settings.rapid7_api_key is None:
            raise RuntimeError("no Rapid7 API key configured (secrets/rapid7_api_key is empty)")
        downloaded = await asyncio.to_thread(
            download,
            settings.rapid7_api_key.get_secret_value(),
            settings.rapid7_region,
            directory,
            timeout=settings.rapid7_export_timeout_seconds,
            client=client,
        )
    except Exception as exc:
        shutil.rmtree(directory, ignore_errors=True)
        await _finish(sessionmaker, run_id, "failed", _describe(exc))
        log.warning("rapid7.fetch_failed", run_id=run_id, error=_describe(exc))
        return None
    async with sessionmaker() as db:
        await db.execute(
            update(Rapid7Run)
            .where(Rapid7Run.id == run_id)
            .values(software_export_id=downloaded.software_export_id, asset_export_id=downloaded.asset_export_id)
        )
        await db.commit()
    return run_id


def _read(
    directory: Path, selections: Sequence[Selection], exposure_groups: dict[str, str]
) -> tuple[Machines, Aggregate]:
    asset_files = table_files(directory, ASSET_PREFIX)
    software_files = table_files(directory, SOFTWARE_PREFIX)
    if not asset_files or not software_files:
        raise RuntimeError(f"export files missing in {directory.name}")
    machines = read_machines(asset_files)
    return machines, aggregate(machines, read_installations(software_files, machines), selections, exposure_groups)


async def import_files(settings: Settings, sessionmaker: async_sessionmaker[AsyncSession], run_id: int) -> None:
    """Stage 2: aggregate the downloaded files into each site's stack, then delete them."""
    directory = run_dir(settings.rapid7_staging_dir, run_id)
    try:
        async with sessionmaker() as db:
            selections = await load_selections(db)
            exposure_groups = await load_exposure_groups(db)
        machines, result = await asyncio.to_thread(_read, directory, selections, exposure_groups)
        now = utcnow()
        async with sessionmaker() as db:  # one transaction: all sites and the catalog, or nothing
            await store_catalog(db, machines, result.machines_with_software)
            records = [await store_stack(db, stack, run_id, now) for stack in result.stacks]
            await db.execute(
                update(Rapid7Run)
                .where(Rapid7Run.id == run_id)
                .values(status="done", finished_at=utcnow(), machines=len(machines), installations=result.rows)
            )
            await db.commit()
        log.info(
            "rapid7.import_done",
            run_id=run_id,
            machines=len(machines),
            installations=result.rows,
            sites=len(records),
            held=sum(1 for record in records if record.status == "held"),
        )
    except Exception as exc:
        await _finish(sessionmaker, run_id, "failed", _describe(exc))
        log.warning("rapid7.import_failed", run_id=run_id, error=_describe(exc))
    finally:
        shutil.rmtree(directory, ignore_errors=True)

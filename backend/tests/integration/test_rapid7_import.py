"""The Rapid7 import against the database: stacks per site, ownership, history, safety, the download stage."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr
from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.inventory.rapid7 import run_dir
from bgk_vuln_radar.inventory.runs import fetch, import_files
from bgk_vuln_radar.models import (
    InventoryImport,
    InventorySource,
    Rapid7GroupSet,
    Rapid7Run,
    SiteRapid7Group,
    Software,
    SoftwareTeam,
)
from rapid7_export import Machine, create_scenario, new_run, scenario_machines, write_export

pytestmark = pytest.mark.db


@pytest.fixture
def staged(settings: Settings, tmp_path: Path) -> Settings:
    return settings.model_copy(update={"rapid7_staging_dir": tmp_path})


async def run_import(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, machines: list[Machine]
) -> int:
    run_id = await new_run(sessionmaker)
    write_export(run_dir(settings.rapid7_staging_dir, run_id), machines)
    await import_files(settings, sessionmaker, run_id)
    return run_id


async def latest_import(db: AsyncSession, site_id: Any) -> InventoryImport:
    record = await db.scalar(
        select(InventoryImport)
        .join(InventorySource, InventorySource.id == InventoryImport.source_id)
        .where(InventorySource.site_id == site_id)
        .order_by(InventoryImport.id.desc())
        .limit(1)
    )
    assert record is not None
    return record


async def test_an_import_fills_each_site_and_forgets_the_machines(
    sessionmaker: async_sessionmaker[AsyncSession], staged: Settings
) -> None:
    scenario = await create_scenario(sessionmaker)
    run_id = await run_import(sessionmaker, staged, scenario_machines())

    async with sessionmaker() as db:
        run = await db.get(Rapid7Run, run_id)
        assert run is not None and run.status == "done" and run.machines == 5 and run.installations == 10
        bgk = (await db.scalars(select(Software).where(Software.site_id == scenario.bgk))).all()
        bga = (await db.scalars(select(Software).where(Software.site_id == scenario.bga))).all()
        assert len(bgk) == 9 and len(bga) == 4
        owned = {
            team: count
            for team, count in await db.execute(
                select(SoftwareTeam.team_id, func.count()).group_by(SoftwareTeam.team_id)
            )
        }
        assert owned == {scenario.linux: 6, scenario.windows: 3}
        record = await latest_import(db, scenario.bgk)
        assert record.status == "done" and record.is_baseline and record.added == 9
        assert record.coverage["groups"]["DMZ"] == 1
        assert await db.scalar(select(func.count()).select_from(Rapid7GroupSet)) == 4
        # No machine is stored anywhere: no host name, IP, agent or asset ID in any inventory table.
        for table in ("software", "software_team", "inventory_import", "rapid7_group_set", "rapid7_run"):
            query = f"SELECT coalesce(string_agg(t::text, ' '), '') FROM {table} t"  # noqa: S608 - fixed names
            dump = (await db.execute(text(query))).scalar_one()
            for secret in ("secret-host", "10.0.0.1", '"m1"', "agent-m"):
                assert secret not in dump, f"{secret} in {table}"
    assert not run_dir(staged.rapid7_staging_dir, run_id).exists(), "the files are deleted after the import"


async def test_missing_software_goes_after_three_imports(
    sessionmaker: async_sessionmaker[AsyncSession], staged: Settings
) -> None:
    scenario = await create_scenario(sessionmaker)
    await run_import(sessionmaker, staged, scenario_machines())
    machines = scenario_machines()
    machines[0].software = machines[0].software[:1]  # nginx is gone from m1

    async def nginx_on_m1(db: AsyncSession) -> Software | None:
        return await db.scalar(
            select(Software).where(
                Software.site_id == scenario.bgk, Software.product == "nginx", Software.exposure == "unknown"
            )
        )

    for missing_runs in (1, 2):
        await run_import(sessionmaker, staged, machines)
        async with sessionmaker() as db:
            entry = await nginx_on_m1(db)
            assert entry is not None and entry.missing_runs == missing_runs
            record = await latest_import(db, scenario.bgk)
            assert not record.is_baseline and record.missing == 1
    await run_import(sessionmaker, staged, machines)
    async with sessionmaker() as db:
        assert await nginx_on_m1(db) is None
        assert (await latest_import(db, scenario.bgk)).removed == 1


@pytest.mark.parametrize("groups", [["Renamed group"], ["BGK Windows"]], ids=["matches nothing", "shrinks below half"])
async def test_a_selection_that_suddenly_shrinks_keeps_the_stack(
    sessionmaker: async_sessionmaker[AsyncSession], staged: Settings, groups: list[str]
) -> None:
    scenario = await create_scenario(sessionmaker)
    await run_import(sessionmaker, staged, scenario_machines())
    async with sessionmaker() as db:
        await db.execute(delete(SiteRapid7Group).where(SiteRapid7Group.site_id == scenario.bgk))
        db.add_all([SiteRapid7Group(site_id=scenario.bgk, group_name=group) for group in groups])
        await db.commit()
    await run_import(sessionmaker, staged, scenario_machines())
    async with sessionmaker() as db:
        record = await latest_import(db, scenario.bgk)
        assert record.status == "held" and "kept" in (record.message or "")
        assert await db.scalar(select(func.count()).where(Software.site_id == scenario.bgk)) == 9


class FakeExports:
    """pyR7ivm's ``bulk.exports``, writing prepared files instead of downloading."""

    def __init__(self, source: Path, calls: list[str]) -> None:
        self.source, self.calls = source, calls

    def create_software_export(self) -> str:
        return "software-export"

    def create_vulnerability_export(self) -> str:
        return "vulnerability-export"

    def wait(self, export_id: str, *, timeout: float | None = None) -> dict[str, Any]:
        self.calls.append(f"wait {export_id}")
        return {}

    def download(self, export_id: str, directory: Path, *, prefixes: list[str]) -> dict[str, list[Path]]:
        self.calls.append(f"download {export_id} {prefixes}")
        for prefix in prefixes:
            shutil.copytree(self.source / prefix, Path(directory) / prefix, dirs_exist_ok=True)
        return {}


async def test_the_download_stage_hands_over_to_the_import(
    sessionmaker: async_sessionmaker[AsyncSession], staged: Settings, tmp_path_factory: pytest.TempPathFactory
) -> None:
    await create_scenario(sessionmaker)
    source = tmp_path_factory.mktemp("rapid7")
    write_export(source, scenario_machines())
    calls: list[str] = []

    class FakeBulk:
        def __init__(self, api_key: str, region: str, **identity: str) -> None:
            calls.append(f"key {api_key} {region} {identity['product']}")
            self.exports = FakeExports(source, calls)

        def __enter__(self) -> FakeBulk:
            return self

        def __exit__(self, *exc: object) -> None:
            pass

    settings = staged.model_copy(update={"rapid7_api_key": SecretStr("the-key")})
    stale = run_dir(settings.rapid7_staging_dir, 999)
    stale.mkdir(parents=True)  # left over from a crashed run
    run_id = await fetch(settings, sessionmaker, "test", client=FakeBulk)
    assert run_id is not None
    assert calls == [
        "key the-key eu bgk-vuln-radar",
        "wait software-export",
        "wait vulnerability-export",
        "download software-export ['asset_software']",
        "download vulnerability-export ['asset']",
    ]
    assert not stale.exists()
    await import_files(settings, sessionmaker, run_id)
    async with sessionmaker() as db:
        run = await db.get(Rapid7Run, run_id)
        assert run is not None and run.status == "done" and run.software_export_id == "software-export"


async def test_without_a_key_the_run_fails_and_says_why(
    sessionmaker: async_sessionmaker[AsyncSession], staged: Settings
) -> None:
    assert await fetch(staged, sessionmaker, "test") is None
    async with sessionmaker() as db:
        run = await db.scalar(select(Rapid7Run))
        assert run is not None and run.status == "failed" and "no Rapid7 API key" in (run.message or "")

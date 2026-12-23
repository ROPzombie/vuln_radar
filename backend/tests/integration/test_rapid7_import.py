"""The Rapid7 import against the database: stacks per site, ownership, history, safety, the download stage."""

from __future__ import annotations

import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq
import pytest
from pydantic import SecretStr
from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.inventory.detections import VULNERABILITY_COLUMNS
from bgk_vuln_radar.inventory.rapid7 import run_dir
from bgk_vuln_radar.inventory.runs import fetch, import_files
from bgk_vuln_radar.models import (
    ExposureGroup,
    InventoryImport,
    InventorySource,
    Rapid7Detection,
    Rapid7DetectionTeam,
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
        # What InsightVM found, per site and team and CVE: machines, not rows (two checks each).
        found = {
            (d.site_id, d.cve_id): (d.machines, d.rapid7_ids, d.first_found)
            for d in await db.scalars(select(Rapid7Detection))
        }
        assert found == {
            (scenario.bgk, "CVE-2024-6387"): (2, ["ubuntu-cve-2024-6387"], datetime(2026, 8, 15, 12, 30, tzinfo=UTC)),
            (scenario.bgk, "CVE-2025-59230"): (1, ["msft-cve-2025-59230"], datetime(2026, 10, 15, 3, 0, tzinfo=UTC)),
            (scenario.bga, "CVE-2025-59230"): (1, ["msft-cve-2025-59230"], datetime(2026, 10, 16, tzinfo=UTC)),
            (scenario.bga, "CVE-2025-11111"): (1, ["google-chrome-cve-2025-11111"], datetime(2026, 10, 20, tzinfo=UTC)),
            (scenario.bga, "CVE-2025-22222"): (1, ["google-chrome-cve-2025-11111"], datetime(2026, 10, 20, tzinfo=UTC)),
        }
        teams = {
            (t.cve_id, t.team_id, t.machines, tuple(t.rapid7_ids))
            for t in await db.scalars(select(Rapid7DetectionTeam))
        }
        assert teams == {
            ("CVE-2024-6387", scenario.linux, 2, ("ubuntu-cve-2024-6387",)),
            ("CVE-2025-59230", scenario.windows, 1, ("msft-cve-2025-59230",)),
        }
        # No machine is stored anywhere: no host name, IP, agent or asset ID, no proof in any table.
        tables = ("software", "software_team", "inventory_import", "rapid7_group_set", "rapid7_run")
        for table in (*tables, "rapid7_detection", "rapid7_detection_team"):
            query = f"SELECT coalesce(string_agg(t::text, ' '), '') FROM {table} t"  # noqa: S608 - fixed names
            dump = (await db.execute(text(query))).scalar_one()
            for secret in ("secret-host", "10.0.0.1", '"m1"', "agent-m", "secret-proof", "ghost"):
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


async def test_new_exposures_move_the_entries_with_their_findings(
    sessionmaker: async_sessionmaker[AsyncSession], staged: Settings
) -> None:
    scenario = await create_scenario(sessionmaker)
    await run_import(sessionmaker, staged, scenario_machines())

    async def entries() -> dict[tuple[str, str], Software]:
        async with sessionmaker() as db:
            return {
                (s.product, s.exposure): s
                for s in await db.scalars(select(Software).where(Software.site_id == scenario.bgk))
            }

    before = await entries()
    async with sessionmaker() as db:  # an admin says what "BGK Linux" stands for
        db.add(ExposureGroup(group_name="BGK Linux", exposure="internal"))
        await db.commit()
    await run_import(sessionmaker, staged, scenario_machines())
    after = await entries()
    # m1's software had no exposure and is internal now: the same entries; m2's stays in the DMZ (it ranks first).
    for product in ("openssl", "nginx"):
        assert after[(product, "internal")].id == before[(product, "unknown")].id
        assert after[(product, "internal")].changed_at is not None  # the matching after it: no news of them
        assert after[(product, "dmz")].id == before[(product, "dmz")].id
        assert after[(product, "dmz")].changed_at is None
        assert (product, "unknown") not in after
    async with sessionmaker() as db:
        record = await latest_import(db, scenario.bgk)
    assert (record.added, record.removed, record.missing) == (0, 0, 0)
    assert record.coverage["exposures"] == {"BGK Linux": "internal", "DMZ": "dmz"}

    # A machine that went into the DMZ moves its software too, but that is news as before.
    machines = scenario_machines()
    machines[2].groups.append("DMZ")  # m3, Windows: Chrome and 7-Zip
    await run_import(sessionmaker, staged, machines)
    moved = await entries()
    assert moved[("Google Chrome", "dmz")].id == after[("Google Chrome", "unknown")].id
    assert moved[("Google Chrome", "dmz")].changed_at is None


@pytest.mark.parametrize("left", [set(), {"m3"}], ids=["matches nothing", "shrinks below half"])
async def test_a_selection_that_suddenly_shrinks_keeps_the_stack(
    sessionmaker: async_sessionmaker[AsyncSession], staged: Settings, left: set[str]
) -> None:
    """Rapid7 renamed the site's asset group, or its export lost machines; the selection is the same."""
    scenario = await create_scenario(sessionmaker)
    await run_import(sessionmaker, staged, scenario_machines())
    machines = scenario_machines()
    for machine in machines:
        if machine.asset_id not in left:
            machine.groups = [group for group in machine.groups if group != "BGK all"]
    for _ in range(2):  # and again: the last import that was done still counts
        await run_import(sessionmaker, staged, machines)
        async with sessionmaker() as db:
            record = await latest_import(db, scenario.bgk)
            assert record.status == "held" and "kept" in (record.message or "")
            assert await db.scalar(select(func.count()).where(Software.site_id == scenario.bgk)) == 9
            # Its detections are kept with the software.
            assert await db.scalar(select(func.count()).where(Rapid7Detection.site_id == scenario.bgk)) == 2


async def test_a_narrower_selection_shrinks_the_site(
    sessionmaker: async_sessionmaker[AsyncSession], staged: Settings
) -> None:
    """An admin chose fewer asset groups: that is no broken export, and the import goes ahead."""
    scenario = await create_scenario(sessionmaker)
    await run_import(sessionmaker, staged, scenario_machines())
    async with sessionmaker() as db:
        await db.execute(delete(SiteRapid7Group).where(SiteRapid7Group.site_id == scenario.bgk))
        db.add(SiteRapid7Group(site_id=scenario.bgk, group_name="BGK Windows"))  # 1 of its 3 machines
        await db.commit()
    await run_import(sessionmaker, staged, scenario_machines())
    async with sessionmaker() as db:
        record = await latest_import(db, scenario.bgk)
    assert (record.status, record.machines) == ("done", 1)
    assert record.coverage["selection"] == ["BGK Windows"]
    assert record.missing > 0  # the Linux machines' software, removed after three such imports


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
    # Downloaded before; its import is queued behind this download ("Sync now" during it).
    waiting = await new_run(sessionmaker)
    write_export(run_dir(settings.rapid7_staging_dir, waiting), scenario_machines())
    run_id = await fetch(settings, sessionmaker, "test", client=FakeBulk)
    assert run_id is not None
    assert calls == [
        "key the-key eu bgk-vuln-radar",
        "wait software-export",
        "wait vulnerability-export",
        "download software-export ['asset_software']",
        "download vulnerability-export ['asset', 'asset_vulnerability']",
    ]
    assert not stale.exists()
    await import_files(settings, sessionmaker, waiting)
    await import_files(settings, sessionmaker, run_id)
    async with sessionmaker() as db:
        before = await db.get(Rapid7Run, waiting)
        assert before is not None and before.status == "done", "the waiting import still had its files"
        run = await db.get(Rapid7Run, run_id)
        assert run is not None and run.status == "done" and run.software_export_id == "software-export"


async def test_without_a_key_the_run_fails_and_says_why(
    sessionmaker: async_sessionmaker[AsyncSession], staged: Settings
) -> None:
    assert await fetch(staged, sessionmaker, "test") is None
    async with sessionmaker() as db:
        run = await db.scalar(select(Rapid7Run))
        assert run is not None and run.status == "failed" and "no Rapid7 API key" in (run.message or "")


async def test_the_detections_table_is_read_without_proof_or_host_data(
    sessionmaker: async_sessionmaker[AsyncSession], staged: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    await create_scenario(sessionmaker)
    read: list[list[str] | None] = []
    original = pq.ParquetFile.iter_batches

    def recording(self: pq.ParquetFile, *args: Any, **kwargs: Any) -> Any:
        read.append(kwargs.get("columns"))
        return original(self, *args, **kwargs)

    monkeypatch.setattr(pq.ParquetFile, "iter_batches", recording)
    await run_import(sessionmaker, staged, scenario_machines())
    assert VULNERABILITY_COLUMNS in read
    assert all(columns is not None and "proof" not in columns for columns in read)


async def test_an_updated_version_keeps_the_entry_and_its_findings(
    sessionmaker: async_sessionmaker[AsyncSession], staged: Settings
) -> None:
    """The same product on the same platform and exposure with another version is the same software: its
    findings and their triage stay; what the new version is not affected by resolves as updated."""
    from bgk_vuln_radar.matching.engine import match_site
    from bgk_vuln_radar.models import Finding, FindingEvent
    from matching_scenario import load_distro_feeds

    scenario = await create_scenario(sessionmaker)
    jammy = ("Linux", "Ubuntu", "Linux", "22.04.5")

    def machine(openssh: str, vim: str) -> Machine:
        software = [("Ubuntu", "openssh-client", openssh, "", "", 1.0), ("Ubuntu", "vim-common", vim, "", "", 1.0)]
        return Machine("m1", ["BGK Linux", "BGK all"], jammy, software=software)

    await run_import(sessionmaker, staged, [machine("1:8.9p1-3ubuntu0.6", "2:8.2.3995-1ubuntu2.20")])
    await load_distro_feeds(sessionmaker, staged)  # the feeds fetch the releases the inventory has
    await match_site(sessionmaker, scenario.bgk)
    async with sessionmaker() as db:
        findings = {f.product: f for f in await db.scalars(select(Finding).where(Finding.site_id == scenario.bgk))}
        assert {"openssh-client", "vim-common"} <= set(findings)
        for finding in findings.values():
            finding.status, finding.triaged_by = "acknowledged", "Ana"
        await db.commit()
        before = {product: (f.id, f.software_id) for product, f in findings.items()}

    # The machine updated: openssh to the fixed version, vim to a newer one still without a fix.
    await run_import(sessionmaker, staged, [machine("1:8.9p1-3ubuntu0.10", "2:8.2.3995-1ubuntu2.31")])
    async with sessionmaker() as db:
        record = await latest_import(db, scenario.bgk)
        software = {s.product: s for s in await db.scalars(select(Software).where(Software.site_id == scenario.bgk))}
    assert (record.added, record.removed, record.missing, record.replaced) == (0, 0, 0, 2)
    vim = software["vim-common"]
    assert (vim.id, vim.version, vim.replaced_version) == (
        before["vim-common"][1],
        "2:8.2.3995-1ubuntu2.31",
        "2:8.2.3995-1ubuntu2.20",
    )
    assert vim.replaced_at is not None and vim.changed_at is None  # not quiet: a new CVE of the new version is news
    await match_site(sessionmaker, scenario.bgk)
    async with sessionmaker() as db:
        vim_finding = await db.get(Finding, before["vim-common"][0])
        ssh_finding = await db.get(Finding, before["openssh-client"][0])
        kinds = list(await db.scalars(select(FindingEvent.kind).where(FindingEvent.site_id == scenario.bgk)))
    assert vim_finding is not None and ssh_finding is not None
    assert (vim_finding.status, vim_finding.triaged_by, vim_finding.version) == (
        "acknowledged",
        "Ana",
        "2:8.2.3995-1ubuntu2.31",
    )
    assert (ssh_finding.status, ssh_finding.status_reason) == ("resolved", "updated to 1:8.9p1-3ubuntu0.10")
    assert "new" not in kinds and "reopened" not in kinds

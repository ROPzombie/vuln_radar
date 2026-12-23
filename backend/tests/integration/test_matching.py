"""Distro feeds to findings, against the database: storing, normalising, matching, keeping findings."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.identity.index import rebuild_product_names
from bgk_vuln_radar.matching import engine
from bgk_vuln_radar.matching.browsers import BROWSER_OUT_OF_WINDOW
from bgk_vuln_radar.matching.engine import match_site
from bgk_vuln_radar.matching.fixes import first_fix
from bgk_vuln_radar.matching.windows import OUT_OF_WINDOW
from bgk_vuln_radar.models import (
    DistroKernel,
    DistroPackage,
    Finding,
    KernelAffected,
    KevEntry,
    Rapid7Detection,
    Rapid7Vulnerability,
    Rapid7VulnerabilityCve,
    RawRecord,
    SiteMatch,
    Software,
    VulnAffected,
    Vulnerability,
)
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.normalize.keys import vp_key
from bgk_vuln_radar.normalize.runner import normalize
from bgk_vuln_radar.sources.distro_oval import OracleOval, UbuntuOval
from bgk_vuln_radar.sources.runner import run_connector
from bgk_vuln_radar.worker.app import TASK_MATCH, WorkerResources, build_app, defer_match, defer_normalize
from matching_scenario import SOFTWARE, FakeDistros, add_software, load_distro_feeds

from conftest import create_site

pytestmark = pytest.mark.db


async def scenario(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings) -> uuid.UUID:
    site = await create_site(sessionmaker, "bgk", "Central hosting")
    await add_software(sessionmaker, site, SOFTWARE)
    await load_distro_feeds(sessionmaker, settings)
    return site


async def findings(sessionmaker: async_sessionmaker[AsyncSession], site: uuid.UUID) -> dict[tuple[str, str, str], Any]:
    async with sessionmaker() as db:
        rows = (await db.scalars(select(Finding).where(Finding.site_id == site))).all()
    return {(f.product, f.version, f.vuln_id): f for f in rows}


async def test_distro_feeds_are_fetched_for_the_releases_in_use(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    site = await create_site(sessionmaker, "bgk")
    await add_software(sessionmaker, site, [*SOFTWARE, ("Ubuntu", "bash", "5.2.21-2ubuntu4", "Ubuntu Linux 24.04")])
    distros = FakeDistros()
    summaries = await load_distro_feeds(sessionmaker, settings, distros)
    assert {name: s.status for name, s in summaries.items()} == {
        "ubuntu_oval": "success",
        "oracle_oval": "success",
        "almalinux_oval": "success",
    }
    # 22.04 and 24.04 are in use; the fixture server has no 24.04 file: a problem, not a failure.
    assert sorted(distros.requests) == sorted(
        [
            "/oval/com.ubuntu.jammy.cve.oval.xml.bz2",
            "/oval/com.ubuntu.noble.cve.oval.xml.bz2",
            "/security/oval/com.oracle.elsa-ol9.xml.bz2",
            "/oval/org.almalinux.alsa-9.xml.bz2",
        ]
    )
    assert summaries["ubuntu_oval"].problems == 2  # the definition without a CVE, and no file for 24.04

    async with sessionmaker() as db:
        openssh = await db.scalar(select(VulnAffected).where(VulnAffected.key == "ubuntu:22.04/src:openssh"))
        packages = {name: source for name, source in await db.execute(select(DistroPackage.name, DistroPackage.source))}
        kernel = await db.get(DistroKernel, ("ubuntu:22.04", "linux"))
        kernels = [
            (name, fixed) for name, fixed in await db.execute(select(KernelAffected.kernel, KernelAffected.fixed))
        ]
        uek = (await db.scalars(select(VulnAffected.ranges).where(VulnAffected.key == "oracle:9/kernel-uek"))).all()
        placeholder = await db.get(Vulnerability, "CVE-2026-1001")
    assert openssh is not None and openssh.ranges == [
        {"status": "affected", "scheme": "deb", "fixed": "1:8.9p1-3ubuntu0.10"}
    ]
    assert (openssh.advisory, openssh.severity, openssh.key_type) == ("USN-6859-1", "high", "distro")
    assert packages["openssh-client"] == "openssh" and packages["g++-mingw-w64"] == "gcc-mingw-w64"
    assert packages["vim-common"] == "vim"
    assert kernel is not None and (kernel.version, kernel.flavors[0]) == ("5.15.0", "generic")
    assert sorted(kernels) == [
        ("linux", "0:5.15.0-121"),
        ("linux-allwinner-5.19", None),
        ("linux-hwe-6.8", "0:6.8.0-45"),
        ("linux-riscv", None),
    ]
    assert len(uek) == 4  # two CVEs, two streams
    # Oracle names CVEs the CVE list has not delivered (here: never): a placeholder keeps them.
    assert placeholder is not None and placeholder.state == "published" and placeholder.description == ""

    async with httpx.AsyncClient(transport=httpx.MockTransport(distros.handler)) as http:
        again = await run_connector(UbuntuOval(), sessionmaker, http, settings)
    assert again.status == "not_modified"  # the file's ETag is unchanged


async def test_matching_distro_packages(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings) -> None:
    site = await scenario(sessionmaker, settings)
    async with sessionmaker() as db:
        db.add(KevEntry(cve_id="CVE-2024-6387", vendor="OpenBSD", product="OpenSSH"))
        await db.commit()
    summary = await match_site(sessionmaker, site)
    found = await findings(sessionmaker, site)
    # Not: gcc (rated low, no fix), older kernel images, the riscv kernel, packages built from the UEK kernel,
    # openssh (fixed for its minor release).
    assert set(found) == {
        ("openssh-client", "1:8.9p1-3ubuntu0.6", "CVE-2024-6387"),
        ("vim-common", "2:8.2.3995-1ubuntu2.20", "CVE-2025-1111"),
        ("linux-image-5.15.0-100-generic", "5.15.0-100.110", "CVE-2024-38618"),
        ("openssh-client", "1:8.9p1-3ubuntu0.7", "CVE-2024-6387"),
        ("openssh-clients", "8.7p1-38.0.1.el9", "CVE-2024-6387"),
        ("kernel-uek-core", "5.15.0-309.180.4.2.el9uek", "CVE-2026-1001"),
        ("kernel-uek-core", "5.15.0-309.180.4.2.el9uek", "CVE-2026-1002"),
    }
    assert (summary.findings, summary.new, summary.resolved) == (7, 7, 0)

    openssh = found[("openssh-client", "1:8.9p1-3ubuntu0.6", "CVE-2024-6387")]
    assert (openssh.verdict, openssh.confidence, openssh.priority) == ("affected", "confirmed", "P1")
    assert openssh.priority_reason == "in CISA KEV" and openssh.is_baseline and openssh.status == "new"
    assert openssh.evidence == [
        {
            "feed": "ubuntu_oval",
            "key": "ubuntu:22.04/src:openssh",
            "origin": "ubuntu:22.04",
            "verdict": "affected",
            "installed": "1:8.9p1-3ubuntu0.6",
            "advisory": "USN-6859-1",
            "severity": "high",
            "fixed": "1:8.9p1-3ubuntu0.10",
        }
    ]
    vim = found[("vim-common", "2:8.2.3995-1ubuntu2.20", "CVE-2025-1111")]
    assert (vim.verdict, vim.confidence, vim.priority) == ("unknown", "probable", "P4")
    assert vim.evidence[0]["note"] == "might be affected; no fix yet" and vim.evidence[0]["severity"] == "medium"
    kernel = found[("linux-image-5.15.0-100-generic", "5.15.0-100.110", "CVE-2024-38618")]
    assert kernel.evidence == [
        {
            "feed": "ubuntu_oval",
            "key": "ubuntu:22.04/kernel:linux",
            "origin": "ubuntu:22.04",
            "verdict": "affected",
            "installed": "0:5.15.0-100",
            "severity": "medium",
            "fixed": "0:5.15.0-121",
        }
    ]
    guessed = found[("openssh-client", "1:8.9p1-3ubuntu0.7", "CVE-2024-6387")]
    assert (guessed.verdict, guessed.confidence) == ("affected", "probable")  # the release was not known
    uek = found[("kernel-uek-core", "5.15.0-309.180.4.2.el9uek", "CVE-2026-1001")]
    assert (
        uek.evidence[0]["fixed"] == "0:5.15.0-325.221.6.4.el9uek" and uek.evidence[0]["advisory"] == "ELSA-2026-500399"
    )


async def test_findings_follow_the_software(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings) -> None:
    site = await scenario(sessionmaker, settings)
    await match_site(sessionmaker, site)
    again = await match_site(sessionmaker, site)
    assert (again.new, again.resolved) == (0, 0)

    key = ("openssh-client", "1:8.9p1-3ubuntu0.6", "CVE-2024-6387")
    software_id = (await findings(sessionmaker, site))[key].software_id
    async with sessionmaker() as db:  # upgraded, as the next import would show it
        await db.execute(update(Software).where(Software.id == software_id).values(version="1:8.9p1-3ubuntu0.10"))
        await db.commit()
    assert (await match_site(sessionmaker, site)).resolved == 1
    gone = (await findings(sessionmaker, site))[key]
    assert gone.evidence[0]["fixed"] == "1:8.9p1-3ubuntu0.10"  # the evidence is kept
    assert (gone.status, gone.status_reason) == ("resolved", "no longer affected") and gone.resolved_at

    async with sessionmaker() as db:  # downgraded again: the same finding reopens
        await db.execute(update(Software).where(Software.id == software_id).values(version="1:8.9p1-3ubuntu0.6"))
        await db.commit()
    assert (await match_site(sessionmaker, site)).new == 1
    back = (await findings(sessionmaker, site))[key]
    assert back.id == gone.id and back.status == "new" and back.resolved_at is None

    async with sessionmaker() as db:  # removed after three missed imports; the CVE gets rejected
        await db.execute(delete(Software).where(Software.id == software_id))
        await db.execute(update(Vulnerability).where(Vulnerability.id == "CVE-2025-1111").values(state="rejected"))
        await db.commit()
    assert (await match_site(sessionmaker, site)).resolved == 2
    async with sessionmaker() as db:
        resolved = await db.execute(select(Finding.vuln_id, Finding.status_reason).where(Finding.status == "resolved"))
        reasons = {vuln_id: reason for vuln_id, reason in resolved}
    assert reasons == {"CVE-2024-6387": "software removed", "CVE-2025-1111": "vulnerability rejected"}

    # A newer kernel arrives: the older image's findings go, the new one is fixed.
    newer = [("Ubuntu", "linux-image-5.15.0-130-generic", "5.15.0-130.140", "Ubuntu Linux 22.04")]
    await add_software(sessionmaker, site, newer)
    assert (await match_site(sessionmaker, site)).resolved == 1
    older = ("linux-image-5.15.0-100-generic", "5.15.0-100.110", "CVE-2024-38618")
    kernel = (await findings(sessionmaker, site))[older]
    assert (kernel.status, kernel.status_reason) == ("resolved", "a newer kernel is installed")

    # Software that arrives later is news: its findings are no baseline.
    await add_software(sessionmaker, site, [("Linux", "openssh", "8.7p1-30.el9", "Oracle Linux 9.6")])
    await match_site(sessionmaker, site)
    later = (await findings(sessionmaker, site))[("openssh", "8.7p1-30.el9", "CVE-2024-6387")]
    assert not later.is_baseline


async def test_a_matching_writes_only_what_it_decides(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Triage or a correction by hand made after the matching read the findings stays: it writes their
    facts, and the status only of those it resolves or reopens."""
    site = await scenario(sessionmaker, settings)
    await match_site(sessionmaker, site)
    await add_software(sessionmaker, site, [("Linux", "openssh", "8.7p1-30.el9", "Oracle Linux 9.6")])
    await match_site(sessionmaker, site)
    key = ("openssh", "8.7p1-30.el9", "CVE-2024-6387")
    before = (await findings(sessionmaker, site))[key]
    assert before.priority != "P1" and not before.is_baseline
    async with sessionmaker() as db:  # news about its CVE: the next matching raises it
        db.add(KevEntry(cve_id="CVE-2024-6387", date_added=utcnow().date()))
        await db.commit()
    write, done = engine.upsert_rows, False

    async def changed_meanwhile(db: AsyncSession, table: Any, rows: Any, key: str, **kwargs: Any) -> None:
        nonlocal done
        if not done:  # before the matching's first write: someone triages it, someone corrects its mark
            done = True
            async with sessionmaker() as other:
                await other.execute(
                    update(Finding)
                    .where(Finding.id == before.id)
                    .values(status="acknowledged", status_reason="patch planned", is_baseline=True)
                )
                await other.commit()
        await write(db, table, rows, key, **kwargs)

    monkeypatch.setattr(engine, "upsert_rows", changed_meanwhile)
    await match_site(sessionmaker, site)
    after = (await findings(sessionmaker, site))[key]
    assert after.priority == "P1"  # the matching's
    assert (after.status, after.status_reason, after.is_baseline) == ("acknowledged", "patch planned", True)


#: CVE-2023-4762 as the CVE list has it: Google's statement, and CISA's enrichment without versions ("*").
CHROME_IN_KEV = {
    "dataType": "CVE_RECORD",
    "dataVersion": "5.1",
    "cveMetadata": {"cveId": "CVE-2023-4762", "state": "PUBLISHED", "datePublished": "2023-09-05T21:20:33Z"},
    "containers": {
        "cna": {
            "descriptions": [{"lang": "en", "value": "Type Confusion in V8 in Google Chrome prior to 116.0.5845.179"}],
            "affected": [
                {
                    "vendor": "Google",
                    "product": "Chrome",
                    "versions": [
                        {
                            "version": "116.0.5845.179",
                            "status": "affected",
                            "lessThan": "116.0.5845.179",
                            "versionType": "custom",
                        }
                    ],
                }
            ],
        },
        "adp": [
            {
                "providerMetadata": {"orgId": "134c704f-9b21-4f2e-91b3-4a467353bcc0", "shortName": "CISA-ADP"},
                "affected": [
                    {
                        "vendor": "google",
                        "product": "chrome",
                        "cpes": ["cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"],
                        "defaultStatus": "unknown",
                        "versions": [{"status": "affected", "version": "*"}],
                    }
                ],
            }
        ],
    },
}


async def test_an_adp_statement_without_versions_decides_nothing(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """Like NVD's: CISA lists Chrome for a CVE of 2023 without versions, Google below 116.0.5845.179. Chrome 156
    is not affected (on 2026-10-27 it was a P1, for the CVE is in KEV)."""
    async with sessionmaker() as db:
        db.add(
            RawRecord(
                source="cvelist", source_id="CVE-2023-4762", payload=CHROME_IN_KEV, sha256="x", fetched_at=utcnow()
            )
        )
        await db.commit()
    await normalize(sessionmaker, "cvelist")
    await rebuild_product_names(sessionmaker)
    async with sessionmaker() as db:
        db.add(KevEntry(cve_id="CVE-2023-4762", date_added=utcnow().date()))
        await db.commit()
    site = await create_site(sessionmaker, "bgk")
    await add_software(
        sessionmaker,
        site,
        [
            ("Google", "Google Chrome", "156.0.8078.48", "Microsoft Windows Server 2022"),
            ("Google", "Google Chrome", "115.0.5790.170", "Microsoft Windows 11"),
        ],
    )
    await match_site(sessionmaker, site)
    async with sessionmaker() as db:
        found = (await db.execute(select(Finding.version, Finding.priority, Finding.evidence))).all()
    assert [(version, priority) for version, priority, _ in found] == [("115.0.5790.170", "P1")]
    assert [item["origin"] for item in found[0].evidence] == ["cna"]


async def test_a_minor_cve_without_a_fix_counts_once_it_is_exploited(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    site = await scenario(sessionmaker, settings)
    await match_site(sessionmaker, site)
    gcc_key = ("gcc-arm-none-eabi", "15:10.3-2021.07-4", "CVE-2002-2439")
    assert gcc_key not in await findings(sessionmaker, site)
    async with sessionmaker() as db:
        db.add(KevEntry(cve_id="CVE-2002-2439", vendor="GNU", product="GCC"))
        await db.commit()
    await match_site(sessionmaker, site)
    gcc = (await findings(sessionmaker, site))[gcc_key]
    assert (gcc.verdict, gcc.confidence, gcc.priority) == ("unknown", "probable", "P1")


async def test_findings_a_feed_brings_with_its_first_data_are_baseline(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    """The site was matched before Ubuntu's feed could be reached (a firewall not open yet, say)."""
    site = await create_site(sessionmaker, "bgk")
    await add_software(sessionmaker, site, SOFTWARE)
    async with httpx.AsyncClient(transport=httpx.MockTransport(FakeDistros().handler)) as http:
        await run_connector(OracleOval(), sessionmaker, http, settings)
        await normalize(sessionmaker, "oracle_oval")
        await match_site(sessionmaker, site)  # the first matching: Oracle's findings, baseline
        await run_connector(UbuntuOval(), sessionmaker, http, settings)
        await normalize(sessionmaker, "ubuntu_oval")
    await match_site(sessionmaker, site)
    ubuntu = [f for f in (await findings(sessionmaker, site)).values() if f.platform.startswith("Ubuntu")]
    assert len(ubuntu) == 4 and all(f.is_baseline for f in ubuntu)

    # News of a feed the site has had before is no baseline.
    async with sessionmaker() as db:
        db.add(Vulnerability(id="CVE-2026-7777", state="published"))
        await db.flush()
        db.add(
            VulnAffected(
                vuln_id="CVE-2026-7777",
                feed="ubuntu_oval",
                origin="ubuntu:22.04",
                key_type="distro",
                key="ubuntu:22.04/src:openssh",
                ranges=[{"status": "affected", "scheme": "deb", "fixed": "1:8.9p1-3ubuntu0.20"}],
                quality="range",
                severity="high",
            )
        )
        await db.commit()
    await match_site(sessionmaker, site)
    fresh = (await findings(sessionmaker, site))[("openssh-client", "1:8.9p1-3ubuntu0.6", "CVE-2026-7777")]
    assert not fresh.is_baseline


async def test_a_site_without_software_has_no_baseline_yet(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    site = await create_site(sessionmaker, "bga")
    other = await scenario(sessionmaker, settings)
    assert (await match_site(sessionmaker, site)).software == 0
    await add_software(sessionmaker, site, SOFTWARE[:1])
    await match_site(sessionmaker, site)
    first = await findings(sessionmaker, site)
    assert [f.is_baseline for f in first.values()] == [True]  # its first software: listed, not alerted
    async with sessionmaker() as db:
        assert await db.scalar(select(func.count()).select_from(SiteMatch)) == 1
        assert await db.scalar(select(func.count()).where(Finding.site_id == other)) == 0  # never matched


async def test_other_software_by_vendor_and_product(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    site = await create_site(sessionmaker, "bgk")
    async with sessionmaker() as db:
        db.add_all(
            [
                Vulnerability(id="CVE-2026-2001", state="published", cvss_score=8.1, attack_vector="NETWORK"),
                Vulnerability(
                    id="CVE-2026-2002",
                    state="published",
                    cvss_score=7.8,
                    attack_vector="NETWORK",
                    published_at=utcnow() - timedelta(days=10),
                ),
            ]
        )
        await db.flush()
        db.add_all(
            [
                VulnAffected(
                    vuln_id="CVE-2026-2001",
                    feed="cvelist",
                    origin="cna",
                    key_type="vp",
                    key="notepad++:notepad++",
                    ranges=[{"status": "affected", "scheme": "semver", "fixed": "8.6.5"}],
                    quality="range",
                ),
                VulnAffected(
                    vuln_id="CVE-2026-2002",
                    feed="cvelist",
                    origin="cna",
                    key_type="vp",
                    key="microsoft:windows server 2025",
                    ranges=[
                        {
                            "status": "affected",
                            "scheme": "generic",
                            "introduced": "10.0.26100.0",
                            "fixed": "10.0.26100.4349",
                        }
                    ],
                    quality="range",
                ),
            ]
        )
        await db.commit()
    await add_software(sessionmaker, site, [("Notepad++ Team", "Notepad++", "8.6.2", "Microsoft Windows 11")])
    await add_software(
        sessionmaker, site, [("Notepad++", "Notepad++", "8.6.2", "Microsoft Windows 11")], exposure="internet-facing"
    )
    await add_software(
        sessionmaker,
        site,
        [("Microsoft", "Windows Server 2025", "24H2", "Microsoft Windows Server 2025")],
        is_os=True,
    )
    await match_site(sessionmaker, site)
    found = await findings(sessionmaker, site)
    assert set(found) == {
        ("Notepad++", "8.6.2", "CVE-2026-2001"),
        ("Windows Server 2025", "24H2", "CVE-2026-2002"),
    }
    notepad = found[("Notepad++", "8.6.2", "CVE-2026-2001")]
    # "Notepad++ Team" is another vendor name: the alias rules of identity resolution follow.
    assert (notepad.verdict, notepad.confidence, notepad.priority) == ("affected", "confirmed", "P2")
    assert notepad.priority_reason == "CVSS 8.1; internet-facing, attackable over the network"
    windows = found[("Windows Server 2025", "24H2", "CVE-2026-2002")]
    assert (windows.verdict, windows.confidence) == ("unknown", "probable")  # its build line only


async def test_windows_itself_counts_for_60_days(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    site = await create_site(sessionmaker, "bgk")
    now = utcnow()
    server, client = (
        ("microsoft:windows server 2025", "10.0.26100"),
        ("microsoft:windows 11 version 25h2", "10.0.26200"),
    )
    cves = [(3001, 10, server), (3002, 200, server), (3003, 300, server), (3004, 10, client)]
    async with sessionmaker() as db:
        for number, days, _ in cves:
            published = now - timedelta(days=days)
            db.add(Vulnerability(id=f"CVE-2026-{number}", state="published", cvss_score=7.8, published_at=published))
        await db.flush()
        db.add(KevEntry(cve_id="CVE-2026-3003", vendor="Microsoft", date_added=(now - timedelta(days=5)).date()))
        for number, _, (key, line) in cves:
            builds = [{"status": "affected", "scheme": "generic", "introduced": f"{line}.0", "fixed": f"{line}.6899"}]
            db.add(
                VulnAffected(
                    vuln_id=f"CVE-2026-{number}",
                    feed="cvelist",
                    origin="cna",
                    key_type="vp",
                    key=key,
                    ranges=builds,
                    quality="range",
                )
            )
        await db.commit()
    windows = [
        ("Microsoft", "Windows Server 2025", "24H2", "Microsoft Windows Server 2025"),
        ("Microsoft", "Windows 11", "25H2", "Microsoft Windows 11"),
        ("Microsoft", "Windows", "", "Microsoft Windows"),  # no release: no build to compare
    ]
    await add_software(sessionmaker, site, windows, is_os=True)
    await match_site(sessionmaker, site)
    found = await findings(sessionmaker, site)
    assert set(found) == {
        ("Windows Server 2025", "24H2", "CVE-2026-3001"),
        ("Windows Server 2025", "24H2", "CVE-2026-3003"),  # old, but new in KEV
        ("Windows 11", "25H2", "CVE-2026-3004"),
    }
    recent = found[("Windows Server 2025", "24H2", "CVE-2026-3001")]
    assert (recent.verdict, recent.confidence, recent.priority) == ("unknown", "probable", "P3")
    (item,) = recent.evidence
    assert (item["installed"], item["fixed"]) == ("10.0.26100", "10.0.26100.6899")
    assert item["note"] == "24H2 is build 10.0.26100; the inventory does not show the installed monthly update"
    assert found[("Windows Server 2025", "24H2", "CVE-2026-3003")].priority == "P1"

    # Two months on, the first one leaves the window.
    async with sessionmaker() as db:
        published = now - timedelta(days=61)
        await db.execute(
            update(Vulnerability).where(Vulnerability.id == "CVE-2026-3001").values(published_at=published)
        )
        await db.commit()
    await match_site(sessionmaker, site)
    aged = (await findings(sessionmaker, site))[("Windows Server 2025", "24H2", "CVE-2026-3001")]
    assert (aged.status, aged.status_reason) == ("resolved", OUT_OF_WINDOW)


async def test_a_browsers_cves_count_for_60_days(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    """2026-12-09: 187 entries of Chrome, Edge and Firefox made 406,000 of a site's 451,000 findings. An
    outdated browser is affected by every CVE since its build; the radar reports the recent ones."""
    site = await create_site(sessionmaker, "bgk")
    now = utcnow()
    chrome, edge, esr, widget = (
        "google:chrome",
        "microsoft:microsoft edge (chromium-based)",
        "mozilla:firefox esr",
        "acme:widget",
    )
    #: number, published days ago, product, fixed in
    cves = [
        (4001, 10, chrome, "159.0.8154.58"),
        (4002, 200, chrome, "155.0.8000.10"),
        (4003, 300, chrome, "154.0.7900.20"),  # old, but new in KEV
        (4004, 300, chrome, "153.0.7800.30"),  # old, and long in KEV
        (4005, 200, edge, "155.0.3900.5"),
        (4006, 10, edge, "159.0.4100.7"),
        (4007, 200, esr, "140.5"),
        (4008, 200, widget, "2.0"),  # other software: every CVE counts
    ]
    async with sessionmaker() as db:
        for number, days, _, _ in cves:
            published = now - timedelta(days=days)
            db.add(Vulnerability(id=f"CVE-2026-{number}", state="published", cvss_score=8.8, published_at=published))
        await db.flush()
        db.add(KevEntry(cve_id="CVE-2026-4003", vendor="Google", date_added=(now - timedelta(days=5)).date()))
        db.add(KevEntry(cve_id="CVE-2026-4004", vendor="Google", date_added=(now - timedelta(days=250)).date()))
        for number, _, key, fixed in cves:
            db.add(
                VulnAffected(
                    vuln_id=f"CVE-2026-{number}",
                    feed="cvelist",
                    origin="cna",
                    key_type="vp",
                    key=key,
                    vendor=key.partition(":")[0],
                    product=key.partition(":")[2],
                    ranges=[{"status": "affected", "scheme": "generic", "fixed": fixed}],
                    quality="range",
                    platforms=[],
                )
            )
        await db.commit()
    await rebuild_product_names(sessionmaker)
    windows = "Microsoft Windows 11"
    await add_software(
        sessionmaker,
        site,
        [
            ("Google", "Google Chrome", "152.0.7977.76", windows),
            ("Google", "Google Chrome", "158.0.8100.12", windows),  # each version gets them, and leaves them out
            ("Microsoft", "Microsoft Edge", "152.0.3800.1", windows),
            ("Mozilla", "Mozilla Firefox ESR (x64 de)", "140.2.0", windows),
            ("Acme", "Widget", "1.0", windows),
        ],
    )
    await match_site(sessionmaker, site)
    found = await findings(sessionmaker, site)
    assert set(found) == {
        ("Google Chrome", "152.0.7977.76", "CVE-2026-4001"),
        ("Google Chrome", "152.0.7977.76", "CVE-2026-4003"),
        ("Google Chrome", "158.0.8100.12", "CVE-2026-4001"),
        ("Microsoft Edge", "152.0.3800.1", "CVE-2026-4006"),  # Edge names its fixed versions: not Microsoft's rule
        ("Widget", "1.0", "CVE-2026-4008"),
    }
    recent = found[("Google Chrome", "152.0.7977.76", "CVE-2026-4001")]
    assert (recent.verdict, recent.confidence) == ("affected", "confirmed")
    assert found[("Google Chrome", "152.0.7977.76", "CVE-2026-4003")].priority == "P1"

    # Two months on, the first one leaves the window: resolved with the reason, and no news about it.
    async with sessionmaker() as db:
        published = now - timedelta(days=61)
        await db.execute(
            update(Vulnerability).where(Vulnerability.id == "CVE-2026-4001").values(published_at=published)
        )
        await db.commit()
    summary = await match_site(sessionmaker, site)
    assert (summary.findings, summary.resolved, summary.news) == (3, 2, 0)
    aged = (await findings(sessionmaker, site))[("Google Chrome", "152.0.7977.76", "CVE-2026-4001")]
    assert (aged.status, aged.status_reason) == ("resolved", BROWSER_OUT_OF_WINDOW)
    again = await match_site(sessionmaker, site)
    assert (again.findings, again.resolved) == (3, 0)  # what is out stays out, and is not written again


async def test_insightvm_answers_what_a_windows_build_line_leaves_open(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    site = await create_site(sessionmaker, "bgk")
    now = utcnow()
    cves = [f"CVE-2026-{number}" for number in (4001, 4002, 4003, 4004)]
    async with sessionmaker() as db:
        for cve in cves:
            db.add(Vulnerability(id=cve, state="published", cvss_score=7.8, published_at=now - timedelta(days=10)))
        await db.flush()
        builds = [{"status": "affected", "scheme": "generic", "introduced": "10.0.26100.0", "fixed": "10.0.26100.6899"}]
        for cve in cves:
            key = "microsoft:windows server 2025"
            db.add(
                VulnAffected(
                    vuln_id=cve, feed="cvelist", origin="cna", key_type="vp", key=key, ranges=builds, quality="range"
                )
            )
        # InsightVM's checks: two for a month, one for two days, none for CVE-2026-4004.
        for cve, days in ((cves[0], 30), (cves[1], 2), (cves[2], 30)):
            db.add(Rapid7Vulnerability(id=f"msft-{cve.lower()}", added=(now - timedelta(days=days)).date()))
            await db.flush()
            db.add(Rapid7VulnerabilityCve(cve_id=cve, rapid7_id=f"msft-{cve.lower()}"))
        await db.commit()
    server = ("Microsoft", "Windows Server 2025", "24H2", "Microsoft Windows Server 2025")
    await add_software(sessionmaker, site, [server], is_os=True)
    await match_site(sessionmaker, site)  # no InsightVM data for the site yet: nothing to go by
    found = {cve: f for (_, _, cve), f in (await findings(sessionmaker, site)).items()}
    assert sorted(found) == cves and {f.confidence for f in found.values()} == {"probable"}

    # The site's import: InsightVM finds CVE-2026-4003 on its machines, and none of the others.
    async with sessionmaker() as db:
        db.add(
            Rapid7Detection(
                site_id=site, cve_id=cves[2], rapid7_ids=["msft-cve-2026-4003"], machines=3, imported_at=now
            )
        )
        await db.commit()
    await match_site(sessionmaker, site)
    found = {cve: f for (_, _, cve), f in (await findings(sessionmaker, site)).items()}
    assert (found[cves[0]].status, found[cves[0]].status_reason) == ("resolved", engine.CHECKED_BY_RAPID7)
    assert (found[cves[1]].status, found[cves[1]].confidence) == ("new", "probable")  # a check of two days
    assert (found[cves[2]].status, found[cves[2]].confidence) == ("new", "confirmed")
    assert (found[cves[3]].status, found[cves[3]].confidence) == ("new", "probable")  # no check: an early warning


async def test_a_cve_fixed_in_the_vendors_service_makes_no_finding(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    site = await create_site(sessionmaker, "bgk")
    texts = {
        "CVE-2025-20291": "Cisco has addressed this vulnerability in the Cisco Webex Meetings service, and no customer "
        "action is needed.",
        "CVE-2025-20292": "A flaw in the Webex Meetings client lets an attacker run code with no user action required.",
    }
    async with sessionmaker() as db:
        for cve, text in texts.items():
            db.add(Vulnerability(id=cve, state="published", description=text, cvss_score=4.3, published_at=utcnow()))
        await db.flush()
        key = vp_key("Cisco", "Webex Meetings")
        for cve in texts:  # "N/A": no versions
            db.add(VulnAffected(vuln_id=cve, feed="cvelist", origin="cna", key_type="vp", key=key, quality="missing"))
        await db.commit()
    await add_software(sessionmaker, site, [("Cisco", "Webex Meetings", "43.4.2", "Microsoft Windows 11")])
    await match_site(sessionmaker, site)
    assert {cve for _, _, cve in await findings(sessionmaker, site)} == {"CVE-2025-20292"}


async def test_firefox_by_mozillas_record_and_its_fix(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    """Mozilla's records list only the versions that fix a CVE; NVD's ranges run ESR and the releases
    together, so NVD alone named ESR 153.3 as the fix of Firefox 151 (CVE-2026-92035)."""
    site = await create_site(sessionmaker, "bgk")
    cve = "CVE-2026-92035"
    mozilla = [
        {"status": "unaffected", "scheme": "rpm", "introduced": "153.3", "fixed": "154"},
        {"status": "unaffected", "scheme": "rpm", "introduced": "156"},
    ]
    nvd = [
        {"status": "affected", "scheme": "generic", "introduced": "141.0", "fixed": "153.3.0"},
        {"status": "affected", "scheme": "generic", "introduced": "154.0.0", "fixed": "156.0.0"},
    ]
    async with sessionmaker() as db:
        db.add(Vulnerability(id=cve, state="published", cvss_score=9.6, published_at=utcnow()))
        await db.flush()
        db.add(
            VulnAffected(
                vuln_id=cve, feed="nvd", origin="nvd", key_type="vp", key="mozilla:firefox", ranges=nvd, quality="range"
            )
        )
        db.add(
            VulnAffected(
                vuln_id=cve,
                feed="cvelist",
                origin="cna",
                key_type="vp",
                key="mozilla:firefox",
                ranges=mozilla,
                quality="range",
            )
        )
        await db.commit()
    firefox = [("Mozilla", "Firefox", version, "Microsoft Windows 11") for version in ("151.0.3.567", "156.0.1")]
    await add_software(sessionmaker, site, firefox)
    await match_site(sessionmaker, site)
    found = await findings(sessionmaker, site)
    assert set(found) == {("Firefox", "151.0.3.567", cve)}
    evidence = found[("Firefox", "151.0.3.567", cve)].evidence
    assert [item["feed"] for item in evidence] == ["cvelist", "nvd"]  # the vendor's first: its fix counts
    fix = first_fix(evidence)
    assert fix is not None and fix.version == "156"


async def test_normalisation_queues_the_matching(
    engine: AsyncEngine, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    site = await create_site(sessionmaker, "bgk")
    await add_software(sessionmaker, site, SOFTWARE)
    distros = FakeDistros()
    async with httpx.AsyncClient(transport=httpx.MockTransport(distros.handler)) as http:
        await run_connector(UbuntuOval(), sessionmaker, http, settings)
        app = build_app(settings, WorkerResources(settings, engine, sessionmaker, http))
        async with app.open_async():
            result = await app.tasks["radar.normalize"](source="ubuntu_oval")
            assert result["records"] > 0
            assert not await defer_match(app)  # one matching of all sites waits already
            assert await defer_match(app, site)
            await app.tasks[TASK_MATCH](site=str(site))
    async with sessionmaker() as db:
        jobs = (await db.execute(text("SELECT task_name, args FROM procrastinate_jobs ORDER BY id"))).all()
        matched = await db.get(SiteMatch, site)
    assert [tuple(j) for j in jobs] == [(TASK_MATCH, {}), (TASK_MATCH, {"site": str(site)})]
    assert matched is not None and matched.findings == 4  # Ubuntu's: the other feeds were not loaded
    assert (await normalize(sessionmaker, "ubuntu_oval")).records == 0  # nothing left


async def test_a_matching_waiting_for_its_retry_is_moved_to_now(
    engine: AsyncEngine, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    """2026-10-26: a matching of the old release waited 60 hours for its retry and held the queueing lock,
    so the normalisations after the update could not queue one."""
    async with httpx.AsyncClient() as http:
        app = build_app(settings, WorkerResources(settings, engine, sessionmaker, http))
        async with app.open_async():
            assert await defer_match(app)
            async with sessionmaker() as db:
                await db.execute(
                    text("UPDATE procrastinate_jobs SET scheduled_at = now() + interval '60 hours', attempts = 3")
                )
                await db.commit()
            assert await defer_match(app)  # moved, not refused
            assert not await defer_match(app)  # now one waits for now
            assert await defer_normalize(app, "cvelist")
    async with sessionmaker() as db:
        jobs = (
            await db.execute(
                text("SELECT task_name, coalesce(scheduled_at, now()) <= now() FROM procrastinate_jobs ORDER BY id")
            )
        ).all()
    assert [tuple(j) for j in jobs] == [(TASK_MATCH, True), ("radar.normalize", True)]


async def test_a_matching_for_a_deleted_site_does_nothing(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    summary = await match_site(sessionmaker, uuid.uuid4())
    assert (summary.software, summary.findings) == (0, 0)
    async with sessionmaker() as db:
        assert await db.scalar(select(func.count()).select_from(SiteMatch)) == 0

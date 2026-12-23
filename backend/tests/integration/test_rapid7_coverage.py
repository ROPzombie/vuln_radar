"""Rapid7 coverage: the content feed, its effects on findings, and what each role sees of it."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.matching.engine import RAPID7_DETECTIONS, match_site
from bgk_vuln_radar.models import (
    Finding,
    KevEntry,
    Rapid7Detection,
    Rapid7DetectionTeam,
    Rapid7Vulnerability,
    Rapid7VulnerabilityCve,
)
from bgk_vuln_radar.normalize.runner import normalize
from bgk_vuln_radar.sources.rapid7_content import Rapid7Content
from bgk_vuln_radar.sources.runner import run_connector
from matching_scenario import OL9, SOFTWARE, U22, add_software, load_distro_feeds
from rapid7_api import FakeInsightVM

from conftest import create_site, create_team, login, sign_in_as

pytestmark = pytest.mark.db


def definition(rapid7_id: str, cves: str, added: str, exploits: list[dict[str, str]] | None = None) -> dict[str, Any]:
    return {
        "id": rapid7_id,
        "title": f"{rapid7_id}: a check",
        "cves": cves,
        "categories": "Ubuntu,Rapid7 Critical",
        "added": f"{added}T00:00:00Z",
        # Today: a later run reads what changed since two days before the last one.
        "modified": f"{datetime.now(UTC).date()}T00:00:00Z",
        "published": "2024-07-01T00:00:00Z",
        "severity": "Critical",
        "cvss_v3_score": 8.1,
        "cvss_v3_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "exploits": exploits or [],
    }


MODULE = {
    "source": "metasploit",
    "id": "auxiliary/scanner/ssh/regresshion",
    "name": "regreSSHion scanner",
    "rank": "normal",
    "skill_level": "novice",
    "description": "long",
}
CATALOG = [
    definition("ubuntu-cve-2024-6387", "CVE-2024-6387", "2024-07-02", [MODULE]),
    definition("oracle_linux-cve-2024-6387", "CVE-2024-6387", "2024-07-05"),
    definition(
        "ubuntu-cve-2025-1111",
        "CVE-2025-1111",
        "2025-02-01",
        [{"source": "exploitdb", "id": "52001", "name": "vim RCE"}],
    ),
    definition("oracle_linux-cve-2026-1001", "CVE-2026-1001", "2026-03-01"),
]


async def load_content(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, records: list[Any] = CATALOG
) -> None:
    keyed = settings.model_copy(update={"rapid7_api_key": SecretStr("the-key")})
    FakeInsightVM.reset(records)
    async with httpx.AsyncClient() as http:
        summary = await run_connector(Rapid7Content(client=FakeInsightVM), sessionmaker, http, keyed)
    assert summary.status == "success", summary
    await normalize(sessionmaker, "rapid7_content")


async def scenario(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, *, content: bool = True
) -> uuid.UUID:
    """bgk: the Linux team owns the Ubuntu software (internet-facing), the Oracle machine belongs to nobody.

    InsightVM finds openssh's CVE on two machines of the site, one of them the Linux team's; vim's on a
    Windows team machine only; the UEK kernel's on the site's (unowned) Oracle machine.
    """
    bgk = await create_site(sessionmaker, "bgk")
    linux = await create_team(sessionmaker, bgk, "linux")
    windows = await create_team(sessionmaker, bgk, "windows")
    await add_software(
        sessionmaker, bgk, [e for e in SOFTWARE if e[3] == U22], team_id=linux, exposure="internet-facing"
    )
    await add_software(sessionmaker, bgk, [e for e in SOFTWARE if e[3] == OL9])
    await load_distro_feeds(sessionmaker, settings)
    if content:
        await load_content(sessionmaker, settings)
    now = datetime.now(UTC)
    found = datetime(2026, 9, 1, tzinfo=UTC)
    async with sessionmaker() as db:
        db.add(KevEntry(cve_id="CVE-2024-6387", vendor="OpenBSD", product="OpenSSH"))
        for cve, machines, checks in [
            ("CVE-2024-6387", 2, ["oracle_linux-cve-2024-6387", "ubuntu-cve-2024-6387"]),
            ("CVE-2025-1111", 1, ["ubuntu-cve-2025-1111"]),
            ("CVE-2026-1001", 1, ["oracle_linux-cve-2026-1001"]),
        ]:
            db.add(
                Rapid7Detection(
                    site_id=bgk, cve_id=cve, rapid7_ids=checks, machines=machines, first_found=found, imported_at=now
                )
            )
        await db.flush()
        db.add_all(
            [
                Rapid7DetectionTeam(
                    site_id=bgk,
                    cve_id="CVE-2024-6387",
                    team_id=linux,
                    rapid7_ids=["ubuntu-cve-2024-6387"],
                    machines=1,
                    first_found=found,
                ),
                Rapid7DetectionTeam(
                    site_id=bgk,
                    cve_id="CVE-2025-1111",
                    team_id=windows,
                    rapid7_ids=["ubuntu-cve-2025-1111"],
                    machines=1,
                    first_found=found,
                ),
            ]
        )
        await db.commit()
    await match_site(sessionmaker, bgk)
    return bgk


async def findings(sessionmaker: async_sessionmaker[AsyncSession]) -> dict[tuple[str, str], Finding]:
    async with sessionmaker() as db:
        rows = (await db.scalars(select(Finding))).all()
    return {(f.product, f.vuln_id): f for f in rows}


async def test_the_content_feed_names_cves_and_replaces_them_when_they_change(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    await load_content(sessionmaker, settings)
    async with sessionmaker() as db:
        names = set((await db.execute(select(Rapid7VulnerabilityCve.cve_id, Rapid7VulnerabilityCve.rapid7_id))).all())
    assert ("CVE-2024-6387", "ubuntu-cve-2024-6387") in names and len(names) == 4
    changed = definition("ubuntu-cve-2024-6387", "CVE-2024-6387,CVE-2024-6409", "2024-07-02")
    await load_content(sessionmaker, settings, [changed])
    async with sessionmaker() as db:
        cves = set(
            await db.scalars(
                select(Rapid7VulnerabilityCve.cve_id).where(Rapid7VulnerabilityCve.rapid7_id == "ubuntu-cve-2024-6387")
            )
        )
    assert cves == {"CVE-2024-6387", "CVE-2024-6409"}


async def test_detections_confirm_and_exploits_raise_the_priority(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    await scenario(sessionmaker, settings)
    found = await findings(sessionmaker)
    openssh = found[("openssh-client", "CVE-2024-6387")]
    first = openssh.evidence[0]
    assert (first["feed"], first["key"]) == (RAPID7_DETECTIONS, "ubuntu-cve-2024-6387")  # the Linux team's check only
    assert first["note"] == "InsightVM finds it on machines of the teams that own this software"
    assert (openssh.verdict, openssh.confidence, openssh.priority) == ("affected", "confirmed", "P1")
    # The Oracle kernel belongs to no team: the site's detection confirms it.
    kernel = found[("kernel-uek-core", "CVE-2026-1001")]
    assert (
        kernel.confidence == "confirmed" and kernel.evidence[0]["note"] == "InsightVM finds it on machines of this site"
    )
    # vim's CVE was found on a Windows team machine only: the Linux team's finding stays probable. Its
    # Exploit-DB entry makes it P2, and internet-facing would need a network attack vector to go further.
    vim = found[("vim-common", "CVE-2025-1111")]
    assert (vim.confidence, vim.priority, vim.priority_reason) == ("probable", "P2", "public exploit (Exploit-DB)")
    assert all(item["feed"] != RAPID7_DETECTIONS for item in vim.evidence)


async def test_an_exploit_counts_where_its_definition_names_the_cve_alone(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    """InsightVM's lists of the CVEs RHEL is not affected by name thousands, with the exploits of all of them:
    no checks. An advisory of several CVEs is a check, but does not say whose its exploit is."""
    bgk = await scenario(sessionmaker, settings)
    before = {key: (f.priority, f.priority_reason) for key, f in (await findings(sessionmaker)).items()}
    lpe = [{"source": "exploitdb", "id": "52999", "name": "Linux Kernel - Local Privilege Escalation"}]
    unaffected = "linuxrpm-rhsa-rhel9-family-unaffected-vulns"
    async with sessionmaker() as db:  # as the normaliser stored it before
        db.add(Rapid7Vulnerability(id=unaffected, exploits=lpe))
        await db.flush()
        db.add(Rapid7VulnerabilityCve(cve_id="CVE-2024-38618", rapid7_id=unaffected))
        await db.commit()
    records = [
        definition(unaffected, "CVE-2024-38618,CVE-2026-1002", "2026-01-01", lpe),
        definition("oracle_linux-elsa-2026-1000", "CVE-2026-1001,CVE-2026-1002", "2026-03-01", lpe),
    ]
    await load_content(sessionmaker, settings, records)
    await match_site(sessionmaker, bgk)
    async with sessionmaker() as db:
        assert await db.get(Rapid7Vulnerability, unaffected) is None
        assert (
            await db.scalars(select(Rapid7VulnerabilityCve).where(Rapid7VulnerabilityCve.rapid7_id == unaffected))
        ).all() == []
    after = {key: (f.priority, f.priority_reason) for key, f in (await findings(sessionmaker)).items()}
    assert after == before  # no borrowed exploit raised anything; vim's own Exploit-DB entry still counts
    assert after[("vim-common", "CVE-2025-1111")] == ("P2", "public exploit (Exploit-DB)")

    await login(client, await make_admin())  # type: ignore[misc]
    url = "/api/sites/bgk/findings"
    listed = {(f["software"]["product"], f["vuln_id"]): f for f in (await client.get(url)).json()["items"]}
    assert listed[("linux-image-5.15.0-100-generic", "CVE-2024-38618")]["rapid7"]["state"] == "no_check"
    kernel = listed[("kernel-uek-core", "CVE-2026-1002")]
    assert (kernel["rapid7"]["state"], kernel["rapid7"]["exploits"]) == ("check", [])  # the advisory checks it
    content = (await client.get(f"{url}/{kernel['id']}")).json()["rapid7_content"]
    assert [check["id"] for check in content["checks"]] == ["oracle_linux-elsa-2026-1000"]
    assert content["exploits"] == []


async def test_findings_show_rapid7_coverage_by_role(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    await scenario(sessionmaker, settings)
    await login(client, await make_admin())  # type: ignore[misc]
    url = "/api/sites/bgk/findings"
    listed = {(f["software"]["product"], f["vuln_id"]): f for f in (await client.get(url)).json()["items"]}
    openssh = listed[("openssh-client", "CVE-2024-6387")]
    assert openssh["confirmed_by"] == "rapid7"
    assert openssh["source"] == "Ubuntu (OVAL), USN-6859-1"  # the advisory, not the detection
    coverage = openssh["rapid7"]
    assert datetime.fromisoformat(coverage.pop("first_found")) == datetime(2026, 9, 1, tzinfo=UTC)
    assert coverage == {
        "state": "detected",
        "check_added": "2024-07-02",
        "machines": 2,  # the site's, for an admin
        "exploits": ["metasploit"],
    }
    assert listed[("vim-common", "CVE-2025-1111")]["rapid7"]["state"] == "detected"
    assert listed[("kernel-uek-core", "CVE-2026-1002")]["rapid7"]["state"] == "no_check"
    no_check = {f["vuln_id"] for f in (await client.get(url, params={"rapid7": "no_check"})).json()["items"]}
    assert no_check == {"CVE-2026-1002", "CVE-2024-38618"}
    summary = (await client.get(f"{url}/summary")).json()
    assert (summary["detected"], summary["no_check"], summary["rapid7_loaded"]) == (4, 2, True)

    detail = (await client.get(f"{url}/{openssh['id']}")).json()
    content = detail["rapid7_content"]
    assert [check["id"] for check in content["checks"]] == ["ubuntu-cve-2024-6387", "oracle_linux-cve-2024-6387"]
    assert content["exploits"] == [
        {
            "source": "metasploit",
            "id": "auxiliary/scanner/ssh/regresshion",
            "name": "regreSSHion scanner",
            "rank": "normal",
            "skill_level": "novice",
            # Only the framework's metadata knows these; this module is Rapid7's content's alone.
            "module_type": "",
            "check": None,
            "severity": "",
            "exploit_type": "",
            "verified": None,
        }
    ]
    assert detail["evidence"][0]["feed_title"] == "Rapid7 InsightVM"
    lookup = (await client.get("/api/vulnerabilities/CVE-2024-6387")).json()
    assert (lookup["rapid7"]["checks_total"], lookup["rapid7"]["check_added"]) == (2, "2024-07-02")


async def test_team_members_see_their_teams_detections(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    await scenario(sessionmaker, settings)
    await sign_in_as(client, sessionmaker, settings, name="linux-analyst", team_roles={"bgk/linux": "analyst"})
    url = "/api/sites/bgk/findings"
    listed = {(f["software"]["product"], f["vuln_id"]): f for f in (await client.get(url)).json()["items"]}
    assert listed[("openssh-client", "CVE-2024-6387")]["rapid7"]["machines"] == 1  # the team's, not the site's
    # Found on another team's machine only: for the Linux team, InsightVM can detect it but has not.
    assert listed[("vim-common", "CVE-2025-1111")]["rapid7"]["state"] == "check"
    summary = (await client.get(f"{url}/summary")).json()
    assert summary["detected"] == 1


async def test_before_the_content_loads_coverage_is_unknown(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    await scenario(sessionmaker, settings, content=False)
    await login(client, await make_admin())  # type: ignore[misc]
    listed = (await client.get("/api/sites/bgk/findings")).json()["items"]
    states = {f["vuln_id"]: f["rapid7"]["state"] for f in listed}
    assert states["CVE-2024-6387"] == "detected" and states["CVE-2026-1002"] == "unknown"
    summary = (await client.get("/api/sites/bgk/findings/summary")).json()
    assert (summary["no_check"], summary["rapid7_loaded"]) == (0, False)
    assert (await client.get("/api/sites/bgk/findings", params={"rapid7": "no_check"})).json()["items"] == []


async def test_the_matching_stores_kev_detection_and_check_on_each_finding(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    """The pages count and filter by three facts stored on the finding (migration 0024); the matching
    writes them and keeps them current, so they always equal what a lookup would say."""
    from sqlalchemy import delete, exists, text

    from bgk_vuln_radar.models import KevEntry, Rapid7Detection, Rapid7VulnerabilityCve, Site

    await scenario(sessionmaker, settings)

    async def truth() -> dict[tuple[str, str], tuple[bool, bool, bool]]:
        async with sessionmaker() as db:
            rows = await db.execute(
                select(
                    Finding.product,
                    Finding.vuln_id,
                    exists().where(KevEntry.cve_id == Finding.vuln_id),
                    exists().where(
                        Rapid7Detection.site_id == Finding.site_id, Rapid7Detection.cve_id == Finding.vuln_id
                    ),
                    exists().where(Rapid7VulnerabilityCve.cve_id == Finding.vuln_id),
                )
            )
            return {(p, v): (kev, det, chk) for p, v, kev, det, chk in rows}

    stored = {k: (f.in_kev, f.detected, f.rapid7_checks) for k, f in (await findings(sessionmaker)).items()}
    assert stored == await truth()
    assert stored[("openssh-client", "CVE-2024-6387")][1:] == (True, True)  # detected, with a check
    assert stored[("kernel-uek-core", "CVE-2026-1002")] == (False, False, False)

    # KEV lists a CVE and InsightVM's detections of the site go: the next matching writes both.
    product, cve = next(key for key, (kev, _, check) in sorted(stored.items()) if not kev and check)
    async with sessionmaker() as db:
        bgk = await db.scalar(select(Site.id).where(Site.slug == "bgk"))
        db.add(KevEntry(cve_id=cve, vendor="", product=product, name=""))
        await db.execute(delete(Rapid7Detection).where(Rapid7Detection.site_id == bgk))
        await db.execute(text("DELETE FROM rapid7_detection_team"))
        await db.commit()
    assert bgk is not None
    await match_site(sessionmaker, bgk)
    stored = {k: (f.in_kev, f.detected, f.rapid7_checks) for k, f in (await findings(sessionmaker)).items()}
    assert stored == await truth()
    assert stored[(product, cve)] == (True, False, True)
    assert not any(det for _, det, _ in stored.values())

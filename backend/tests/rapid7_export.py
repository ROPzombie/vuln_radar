"""Small Rapid7 Bulk Export files, shaped like the real ones (schema as of 2026-10-23), and a scenario.

The scenario: site ``bgk`` (asset group "BGK all") with teams ``linux`` ("BGK
Linux") and ``windows`` ("BGK Windows"), site ``bga`` ("BGA all") without
teams, and the group "DMZ" standing for the exposure ``dmz``.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.inventory.rapid7 import ASSET_PREFIX, SOFTWARE_PREFIX, VULNERABILITY_PREFIX
from bgk_vuln_radar.models import ExposureGroup, Rapid7Run, SiteRapid7Group, TeamRapid7Group

from conftest import create_site, create_team

_STRINGS = pa.list_(pa.field("element", pa.string(), nullable=False))
_TAGS = pa.list_(pa.field("element", pa.struct([("name", pa.string()), ("tagType", pa.string())]), nullable=False))
ASSET_SCHEMA = pa.schema(
    [
        ("orgId", pa.string()),
        ("assetId", pa.string()),
        ("agentId", pa.string()),
        ("awsInstanceId", pa.string()),
        ("azureResourceId", pa.string()),
        ("gcpObjectId", pa.string()),
        ("mac", pa.string()),
        ("ip", pa.string()),
        ("hostName", pa.string()),
        ("osArchitecture", pa.string()),
        ("osFamily", pa.string()),
        ("osProduct", pa.string()),
        ("osVendor", pa.string()),
        ("osVersion", pa.string()),
        ("osType", pa.string()),
        ("osDescription", pa.string()),
        ("riskScore", pa.float64()),
        ("sites", _STRINGS),
        ("assetGroups", _STRINGS),
        ("tags", _TAGS),
    ]
)
SOFTWARE_SCHEMA = pa.schema(
    [
        ("orgId", pa.string()),
        ("assetId", pa.string()),
        ("product", pa.string()),
        ("family", pa.string()),
        ("vendor", pa.string()),
        ("version", pa.string()),
        ("type", pa.string()),
        ("certainty", pa.float64()),
    ]
)

# The columns of the real table (probe of 2026-10-25) that matter here; most others left out.
VULNERABILITY_SCHEMA = pa.schema(
    [
        ("orgId", pa.string()),
        ("assetId", pa.string()),
        ("vulnId", pa.string()),
        ("checkId", pa.string()),
        ("port", pa.int32()),
        ("protocol", pa.string()),
        ("proof", pa.string()),
        ("firstFoundTimestamp", pa.timestamp("us")),
        ("cves", _STRINGS),
        ("description", pa.string()),
        ("title", pa.string()),
        ("hasExploits", pa.bool_()),
    ]
)

UBUNTU = ("Linux", "Ubuntu", "Linux", "24.04.3")
WINDOWS_SERVER = ("Windows", "Microsoft", "Windows Server 2022", "10.0.20348")
WINDOWS_11 = ("Windows", "Microsoft", "Windows 11 Enterprise", "10.0.26100")
ALMA = ("Linux", "AlmaLinux", "Linux", "9.7")


@dataclass
class Machine:
    asset_id: str
    groups: list[str]
    os: tuple[str, str, str, str] = UBUNTU
    os_type: str = "Server"
    #: (vendor, product, version, family, type, certainty)
    software: list[tuple[str, str, str, str, str, float]] = field(default_factory=list)
    #: What InsightVM found: (vulnerability ID, CVEs, first found)
    detections: list[tuple[str, list[str], datetime]] = field(default_factory=list)


def scenario_machines() -> list[Machine]:
    openssh = ("ubuntu-cve-2024-6387", ["CVE-2024-6387"])
    rasman = ("msft-cve-2025-59230", ["CVE-2025-59230"])
    openssl = ("Ubuntu", "openssl", "3.0.13-0ubuntu3.4", "", "", 1.0)
    nginx = ("Ubuntu", "nginx", "1.24.0-2ubuntu7", "", "", 1.0)
    chrome = ("Google", "Google Chrome", "141.0.7390.65", "", "", 1.0)
    return [
        Machine(
            "m1",
            ["BGK Linux", "BGK all"],
            software=[openssl, nginx],
            detections=[(*openssh, datetime(2026, 9, 1, 8, 0)), ("ssh-weak-mac-algorithms", [], datetime(2026, 1, 1))],
        ),
        Machine(
            "m2",
            ["BGK Linux", "BGK all", "DMZ"],
            software=[openssl, nginx],
            detections=[(*openssh, datetime(2026, 8, 15, 12, 30))],
        ),
        Machine(
            "m3",
            ["BGK Windows", "BGK all"],
            WINDOWS_SERVER,
            software=[chrome, ("Igor Pavlov", "7-Zip", "24.08", "", "", 0.6)],
            detections=[(*rasman, datetime(2026, 10, 15, 3, 0))],
        ),
        Machine(
            "m4",
            ["BGA all"],
            WINDOWS_11,
            "Workstation",
            software=[
                chrome,
                (
                    "Microsoft",
                    "Microsoft.LockApp",
                    "10.0.26100.1301",
                    "Intune Store App",
                    "Application Management",
                    1.0,
                ),
            ],
            detections=[
                (*rasman, datetime(2026, 10, 16)),
                ("google-chrome-cve-2025-11111", ["CVE-2025-11111", "CVE-2025-22222"], datetime(2026, 10, 20)),
            ],
        ),
        Machine("m5", ["BGA all"], ALMA),  # only an OS fingerprint, no software list
    ]


def write_export(directory: Path, machines: list[Machine]) -> None:
    """``part-0000.parquet`` in ``<directory>/asset``, ``.../asset_software`` and ``.../asset_vulnerability``."""
    assets = [
        {
            "orgId": "org",
            "assetId": m.asset_id,
            "agentId": f"agent-{m.asset_id}",
            "mac": "00:11:22:33:44:55",
            "ip": "10.0.0.1",
            "hostName": f"secret-host-{m.asset_id}",
            "osArchitecture": "x86_64",
            "osFamily": m.os[0],
            "osVendor": m.os[1],
            "osProduct": m.os[2],
            "osVersion": m.os[3],
            "osType": m.os_type,
            "osDescription": " ".join(m.os[1:]),
            "riskScore": 1.0,
            "sites": ["Rapid7 Insight Agents"],
            "assetGroups": m.groups,
            "tags": [{"name": "Prod", "tagType": "CUSTOM"}],
        }
        for m in machines
    ]
    software = [
        {
            "orgId": "org",
            "assetId": m.asset_id,
            "vendor": vendor,
            "product": product,
            "version": version,
            "family": family,
            "type": type_,
            "certainty": certainty,
        }
        for m in machines
        for vendor, product, version, family, type_, certainty in m.software
    ]
    # Rows the import must skip: an unknown machine and a row without a product.
    software.append(
        {
            "orgId": "org",
            "assetId": "ghost",
            "product": "x",
            "vendor": "",
            "version": "1",
            "family": "",
            "type": "",
            "certainty": 1.0,
        }
    )
    software.append(
        {
            "orgId": "org",
            "assetId": "m1",
            "product": "",
            "vendor": "",
            "version": "",
            "family": "",
            "type": "",
            "certainty": 1.0,
        }
    )
    detections = [
        {
            "orgId": "org",
            "assetId": m.asset_id,
            "vulnId": vuln,
            "checkId": f"{vuln}-check-{check}",
            "port": 22 * check,
            "protocol": "tcp",
            "proof": f"secret-proof on secret-host-{m.asset_id}",
            "firstFoundTimestamp": found,
            "cves": cves,
            "description": "long text",
            "title": "title",
            "hasExploits": False,
        }
        for m in machines
        for vuln, cves, found in m.detections
        for check in (1, 2)  # a row per check: one machine is still one machine
    ]
    detections.append({"orgId": "org", "assetId": "ghost", "vulnId": "x-cve-2025-1", "cves": ["CVE-2025-1000"]})
    tables = (
        (ASSET_PREFIX, assets, ASSET_SCHEMA),
        (SOFTWARE_PREFIX, software, SOFTWARE_SCHEMA),
        (VULNERABILITY_PREFIX, detections, VULNERABILITY_SCHEMA),
    )
    for prefix, rows, schema in tables:
        (directory / prefix).mkdir(parents=True, exist_ok=True)
        pq.write_table(pa.Table.from_pylist(rows, schema=schema), directory / prefix / "part-0000.parquet")


@dataclass
class Scenario:
    bgk: uuid.UUID
    bga: uuid.UUID
    linux: uuid.UUID
    windows: uuid.UUID


async def create_scenario(sessionmaker: async_sessionmaker[AsyncSession]) -> Scenario:
    bgk = await create_site(sessionmaker, "bgk", "Central hosting")
    bga = await create_site(sessionmaker, "bga", "BGA Bremen")
    linux = await create_team(sessionmaker, bgk, "linux")
    windows = await create_team(sessionmaker, bgk, "windows")
    async with sessionmaker() as db:
        db.add_all(
            [
                SiteRapid7Group(site_id=bgk, group_name="BGK all"),
                SiteRapid7Group(site_id=bga, group_name="BGA all"),
                TeamRapid7Group(team_id=linux, group_name="BGK Linux"),
                TeamRapid7Group(team_id=windows, group_name="BGK Windows"),
                ExposureGroup(group_name="DMZ", exposure="dmz"),
            ]
        )
        await db.commit()
    return Scenario(bgk, bga, linux, windows)


async def new_run(sessionmaker: async_sessionmaker[AsyncSession]) -> int:
    async with sessionmaker() as db:
        run = Rapid7Run(trigger="test")
        db.add(run)
        await db.commit()
        return run.id

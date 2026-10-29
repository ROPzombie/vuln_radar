"""A site whose software the distro feeds (the OVAL fixtures) describe, for matcher and API tests."""

from __future__ import annotations

import bz2
import hashlib
import uuid

import httpx
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import InventorySource, Software, SoftwareTeam
from bgk_vuln_radar.normalize.runner import normalize
from bgk_vuln_radar.sources.distro_oval import AlmaLinuxOval, OracleOval, UbuntuOval
from bgk_vuln_radar.sources.runner import RunSummary, run_connector

from conftest import FIXTURES

OVAL = FIXTURES / "oval"
FEED_FILES = {
    "/oval/com.ubuntu.jammy.cve.oval.xml.bz2": "ubuntu-jammy.xml",
    "/security/oval/com.oracle.elsa-ol9.xml.bz2": "oracle-ol9.xml",
    "/oval/org.almalinux.alsa-9.xml.bz2": "almalinux-9.xml",
}
U22, U, OL9, ALMA = "Ubuntu Linux 22.04", "Ubuntu Linux", "Oracle Linux 9.6", "AlmaLinux 9.7"

#: (vendor, product, version, platform)
SOFTWARE = [
    ("Ubuntu", "openssh-client", "1:8.9p1-3ubuntu0.6", U22),  # CVE-2024-6387, fixed in ubuntu0.10
    ("Ubuntu", "openssh-server", "1:8.9p1-3ubuntu0.10", U22),  # fixed
    ("Ubuntu", "gcc-arm-none-eabi", "15:10.3-2021.07-4", U22),  # CVE-2002-2439: low, no fix: no finding
    ("Ubuntu", "vim-common", "2:8.2.3995-1ubuntu2.20", U22),  # CVE-2025-1111: medium, might be affected
    ("Ubuntu", "linux-image-5.15.0-100-generic", "5.15.0-100.110", U22),  # kernel "linux", fixed from ABI 121
    ("Ubuntu", "linux-image-5.15.0-91-generic", "5.15.0-91.101", U22),  # an older image of it: not matched
    ("Ubuntu", "linux-modules-5.15.0-100-generic", "5.15.0-100.110", U22),  # the same kernel: no findings
    ("Ubuntu", "linux-image-6.8.0-50-generic", "6.8.0-50.51~22.04.1", U22),  # "linux-hwe-6.8", fixed from 45
    ("Ubuntu", "openssh-client", "1:8.9p1-3ubuntu0.7", U),  # release unknown: probable
    ("Linux", "openssh-clients", "8.7p1-38.0.1.el9", OL9),  # ELSA-2024-12468: fixed in 38.0.2
    ("Linux", "openssh", "8.7p1-40.0.1.el9", OL9),  # fixed; the 9.8 rebuild (ELSA-2026-9001) does not undo it
    ("Linux", "kernel-uek", "5.15.0-309.180.4.2.el9uek", OL9),  # the metapackage of the kernel below
    ("Linux", "kernel-uek-core", "5.15.0-309.180.4.2.el9uek", OL9),  # ELSA-2026-500399, stream 5.15.0
    ("Linux", "kernel-uek-modules", "5.15.0-309.180.4.2.el9uek", OL9),  # built from it: no findings of its own
    ("Linux", "kernel-uek-core", "5.15.0-300.1.1.el9uek", OL9),  # an older image of it: not matched
    ("Linux", "webkit2gtk3", "2.48.1-1.el9_5", ALMA),  # its minor release's build: fixed
    ("Debian", "openssh-client", "1:9.2p1-2", "Debian Linux 13"),  # no Debian data: never matched
    ("Ubuntu", "Linux", "22.04", U22),  # the OS of a Linux machine: its packages tell
]


class FakeDistros:
    """The three distributions' OVAL servers, serving the fixtures with ETags."""

    def __init__(self) -> None:
        self.requests: list[str] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request.url.path)
        name = FEED_FILES.get(request.url.path)
        if name is None:
            return httpx.Response(404)
        etag = f'"{name}"'
        if request.headers.get("if-none-match") == etag:
            return httpx.Response(304)
        return httpx.Response(200, content=bz2.compress((OVAL / name).read_bytes()), headers={"ETag": etag})


async def add_software(
    sessionmaker: async_sessionmaker[AsyncSession],
    site_id: uuid.UUID,
    entries: list[tuple[str, str, str, str]],
    *,
    exposure: str = "internal",
    is_os: bool = False,
    team_id: uuid.UUID | None = None,
) -> list[uuid.UUID]:
    async with sessionmaker() as db:
        source = InventorySource(site_id=site_id, kind="manual", name=f"test-{uuid.uuid4().hex[:6]}")
        db.add(source)
        await db.flush()
        rows = []
        for vendor, product, version, platform in entries:
            os_entry = is_os or (product, vendor) == ("Linux", "Ubuntu")
            key = hashlib.sha256(f"{vendor}|{product}|{version}|{platform}|{os_entry}".encode()).hexdigest()
            rows.append(
                Software(
                    site_id=site_id,
                    source_id=source.id,
                    key=key,
                    vendor=vendor,
                    product=product,
                    version=version,
                    platform=platform,
                    os_family="Windows" if "Windows" in platform else "Linux",
                    exposure=exposure,
                    is_os=os_entry,
                    installations=1,
                )
            )
        db.add_all(rows)
        await db.flush()
        if team_id is not None:
            db.add_all([SoftwareTeam(software_id=row.id, team_id=team_id, installations=1) for row in rows])
        await db.commit()
        return [row.id for row in rows]


async def load_distro_feeds(
    sessionmaker: async_sessionmaker[AsyncSession], settings: Settings, distros: FakeDistros | None = None
) -> dict[str, RunSummary]:
    """Fetch and normalise the three distro feeds (the inventory must already have their platforms)."""
    distros = distros or FakeDistros()
    summaries = {}
    async with httpx.AsyncClient(transport=httpx.MockTransport(distros.handler)) as http:
        for connector in (UbuntuOval(), OracleOval(), AlmaLinuxOval()):
            summaries[connector.name] = await run_connector(connector, sessionmaker, http, settings)
            await normalize(sessionmaker, connector.name)
    return summaries

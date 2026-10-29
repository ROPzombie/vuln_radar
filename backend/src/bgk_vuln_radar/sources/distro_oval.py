"""Advisories of the Linux distributions from their OVAL files: Ubuntu, Oracle Linux, AlmaLinux.

They say which version of a distro package fixes a CVE, in the package names
Rapid7 reports (``openssh-client``, ``libssl3``, ``kernel-uek``). OSV has the
same facts for Ubuntu, but under source package names and in a 791 MB archive;
the distributions' own files are 1 to 13 MB per release.

Only the releases the inventory has are fetched: a machine's platform ("Oracle
Linux 9.6") names its release (``prepare``). Each release is one file, fetched
with a conditional request, so an unchanged release costs one request. A
release without a file (an old or unknown one) is reported as a problem of the
run and does not stop the others.
"""

from __future__ import annotations

import asyncio
import bz2
import io
from abc import abstractmethod
from collections.abc import AsyncIterator
from datetime import timedelta
from typing import IO, ClassVar

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.matching.distros import ALMALINUX, ORACLE, UBUNTU, UBUNTU_CODENAMES, Distro, distro_of
from bgk_vuln_radar.models import Software
from bgk_vuln_radar.sources.base import Connector, FeedFormatError, FeedRecord, FetchContext, RecordProblem
from bgk_vuln_radar.sources.http import FeedHTTPError
from bgk_vuln_radar.sources.oval import OvalError, OvalResult, parse_rpm, parse_ubuntu

MiB = 1024 * 1024


async def releases_in_use(db: AsyncSession, distro: Distro) -> list[str]:
    """The releases of ``distro`` on the inventory's machines; its defaults if only unknown releases are."""
    releases: set[str] = set()
    unknown = False
    for platform in await db.scalars(select(Software.platform).where(Software.platform != "").distinct()):
        found = distro_of(platform)
        if found is None or found[0] is not distro:
            continue
        if found[1]:
            releases.add(found[1])
        else:
            unknown = True
    if unknown and not releases:
        releases.update(distro.default_releases)
    return sorted(releases)


class OvalFeed(Connector):
    """One distribution's OVAL files, one per release in use."""

    distro: ClassVar[Distro]
    interval: ClassVar[timedelta] = timedelta(hours=6)
    #: Parsing the Ubuntu file of one release takes about half a minute.
    lease: ClassVar[timedelta] = timedelta(minutes=30)
    #: Most runs find every file unchanged.
    steady_volume: ClassVar[bool] = False
    MAX_BYTES: ClassVar[int] = 64 * MiB
    #: Ubuntu 22.04: 12.5 MB compressed, 309 MB of XML.
    MAX_XML_BYTES: ClassVar[int] = 1024 * MiB

    def __init__(self) -> None:
        self.releases: list[str] = []

    async def prepare(self, db: AsyncSession) -> None:
        self.releases = await releases_in_use(db, self.distro)

    @abstractmethod
    def url(self, release: str) -> str | None:
        """The OVAL file of ``release``, or None for a release without one."""

    @abstractmethod
    def parse(self, stream: IO[bytes], release: str) -> OvalResult: ...

    def _parse(self, content: bytes, release: str) -> OvalResult:
        try:
            with bz2.BZ2File(io.BytesIO(content)) as stream:
                return self.parse(stream, release)
        except OvalError as exc:
            raise FeedFormatError(f"{self.distro.title} {release}: {exc}") from exc

    async def fetch(self, ctx: FetchContext) -> AsyncIterator[FeedRecord | RecordProblem]:
        files = {release: dict(seen) for release, seen in (ctx.cursor.get("files") or {}).items()}
        changed = False
        for release in self.releases:
            url = self.url(release)
            if url is None:
                yield RecordProblem(release, f"no OVAL data known for {self.distro.title} {release}")
                continue
            seen = files.get(release, {})
            try:
                response = await ctx.client.get(
                    url,
                    max_bytes=self.MAX_BYTES,
                    etag=seen.get("etag"),
                    last_modified=seen.get("last_modified"),
                    accept="*/*",
                )
            except FeedHTTPError as exc:
                if exc.status != 404:
                    raise
                yield RecordProblem(release, f"no OVAL file for {self.distro.title} {release}: {url}")
                continue
            if response.not_modified:
                continue
            result = await asyncio.to_thread(self._parse, response.content, release)
            for source_id, error in result.problems:
                yield RecordProblem(source_id, error)
            for source_id, payload in result.records:
                yield FeedRecord(source_id, payload)
            files[release] = {"etag": response.etag, "last_modified": response.last_modified}
            changed = True
        ctx.cursor = {"files": files, "releases": self.releases}
        if not changed:
            ctx.mark_not_modified()


class UbuntuOval(OvalFeed):
    name: ClassVar[str] = "ubuntu_oval"
    title: ClassVar[str] = "Ubuntu (OVAL)"
    schedule: ClassVar[str] = "40 */6 * * *"
    allowed_hosts: ClassVar[frozenset[str]] = frozenset({"security-metadata.canonical.com"})
    distro: ClassVar[Distro] = UBUNTU

    def url(self, release: str) -> str | None:
        codename = UBUNTU_CODENAMES.get(release)
        if codename is None:
            return None
        return f"https://security-metadata.canonical.com/oval/com.ubuntu.{codename}.cve.oval.xml.bz2"

    def parse(self, stream: IO[bytes], release: str) -> OvalResult:
        return parse_ubuntu(stream, release, max_bytes=self.MAX_XML_BYTES)


class OracleOval(OvalFeed):
    name: ClassVar[str] = "oracle_oval"
    title: ClassVar[str] = "Oracle Linux (OVAL)"
    schedule: ClassVar[str] = "45 */6 * * *"
    allowed_hosts: ClassVar[frozenset[str]] = frozenset({"linux.oracle.com"})
    distro: ClassVar[Distro] = ORACLE

    def url(self, release: str) -> str | None:
        return f"https://linux.oracle.com/security/oval/com.oracle.elsa-ol{release}.xml.bz2"

    def parse(self, stream: IO[bytes], release: str) -> OvalResult:
        return parse_rpm(stream, release, advisory_sources=frozenset({"elsa"}), max_bytes=self.MAX_XML_BYTES)


class AlmaLinuxOval(OvalFeed):
    name: ClassVar[str] = "almalinux_oval"
    title: ClassVar[str] = "AlmaLinux (OVAL)"
    schedule: ClassVar[str] = "55 */6 * * *"
    allowed_hosts: ClassVar[frozenset[str]] = frozenset({"security.almalinux.org"})
    distro: ClassVar[Distro] = ALMALINUX

    def url(self, release: str) -> str | None:
        return f"https://security.almalinux.org/oval/org.almalinux.alsa-{release}.xml.bz2"

    def parse(self, stream: IO[bytes], release: str) -> OvalResult:
        return parse_rpm(stream, release, advisory_sources=frozenset({"ALSA"}), max_bytes=self.MAX_XML_BYTES)

"""Metasploit's modules and Rapid7's posts against the database: stored, normalised, and in the findings."""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.identity.index import rebuild_product_names
from bgk_vuln_radar.matching.engine import match_site
from bgk_vuln_radar.models import (
    Finding,
    MetasploitModule,
    MetasploitModuleCve,
    Rapid7Post,
    Rapid7PostCve,
    VulnAffected,
    Vulnerability,
)
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.normalize.runner import normalize
from bgk_vuln_radar.sources.metasploit import MetasploitModules
from bgk_vuln_radar.sources.rapid7_blog import Rapid7Blog
from bgk_vuln_radar.sources.runner import run_connector
from matching_scenario import add_software

from conftest import FIXTURES, create_site, login

pytestmark = pytest.mark.db

MODULES = (FIXTURES / "metasploit_modules_sample.json").read_bytes()
BLOG = (FIXTURES / "rapid7_blog_sample.xml").read_bytes()


def feeds(request: httpx.Request) -> httpx.Response:
    if request.url.host == "raw.githubusercontent.com":
        return httpx.Response(200, content=MODULES, headers={"ETag": '"msf-1"'})
    if request.url.host == "www.rapid7.com":
        return httpx.Response(200, content=BLOG, headers={"Last-Modified": "Mon, 26 Oct 2026 18:18:01 GMT"})
    return httpx.Response(404)


async def load_feeds(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings) -> None:
    async with httpx.AsyncClient(transport=httpx.MockTransport(feeds)) as http:
        for connector in (MetasploitModules(), Rapid7Blog()):
            summary = await run_connector(connector, sessionmaker, http, settings)
            assert summary.status == "success", summary
    for source in ("metasploit", "rapid7_blog"):
        assert (await normalize(sessionmaker, source)).problems == 0


async def test_modules_and_posts_are_stored(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings) -> None:
    await load_feeds(sessionmaker, settings)
    async with sessionmaker() as db:
        modules = {m.fullname: m for m in await db.scalars(select(MetasploitModule))}
        module_cves = set((await db.execute(select(MetasploitModuleCve.module, MetasploitModuleCve.cve_id))).all())
        posts = {p.kind: p for p in await db.scalars(select(Rapid7Post))}
        post_cves = set(await db.scalars(select(Rapid7PostCve.cve_id)))
    assert sorted(modules) == [
        "auxiliary/scanner/http/log4shell_scanner",
        "exploit/windows/smb/ms17_010_eternalblue",
        "post/android/local/koffee",
    ]
    assert ("exploit/windows/smb/ms17_010_eternalblue", "CVE-2017-0144") in module_cves
    assert modules["exploit/windows/smb/ms17_010_eternalblue"].check
    assert posts["etr"].title.startswith("CVE-2026-102764") and posts["etr"].link.startswith("https://www.rapid7.com/")
    assert post_cves == {"CVE-2026-102764", "CVE-2026-1731", "CVE-2026-108065"}


async def test_modules_and_emergent_threat_posts_raise_findings_to_p2(
    client: httpx.AsyncClient,
    make_admin: Callable[..., object],
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    await load_feeds(sessionmaker, settings)
    # One product with three CVEs: a Metasploit scanner names the first, an ETR post the second,
    # and only a post module (which needs a session first) the third.
    cves = ("CVE-2021-44228", "CVE-2026-102764", "CVE-2020-8539")
    async with sessionmaker() as db:
        for cve in cves:
            published = utcnow() - timedelta(days=30)
            db.add(Vulnerability(id=cve, state="published", cvss_score=5.0, published_at=published))
        await db.flush()
        for cve in cves:
            db.add(
                VulnAffected(
                    vuln_id=cve,
                    feed="cvelist",
                    origin="cna",
                    key_type="vp",
                    key="acme:widget",
                    vendor="Acme",
                    product="Widget",
                    ranges=[{"status": "affected", "scheme": "generic", "fixed": "2.0"}],
                    quality="range",
                    platforms=[],
                )
            )
        await db.commit()
    await rebuild_product_names(sessionmaker)
    site = await create_site(sessionmaker, "bga")
    await add_software(sessionmaker, site, [("Acme", "Widget", "1.0", "Microsoft Windows 11")])
    await match_site(sessionmaker, site)
    async with sessionmaker() as db:
        found = {f.vuln_id: f for f in await db.scalars(select(Finding))}
    assert {cve: (f.priority, f.priority_reason) for cve, f in found.items()} == {
        "CVE-2021-44228": ("P2", "public exploit (Metasploit)"),
        "CVE-2026-102764": ("P2", "Rapid7 emergent threat response"),
        "CVE-2020-8539": ("P4", "CVSS 5"),
    }

    await login(client, await make_admin())  # type: ignore[misc]
    listed = {f["vuln_id"]: f for f in (await client.get("/api/sites/bga/findings")).json()["items"]}
    assert listed["CVE-2021-44228"]["rapid7"]["exploits"] == ["metasploit"]
    assert listed["CVE-2020-8539"]["rapid7"]["exploits"] == []  # a post module is no public exploit
    log4shell = (await client.get(f"/api/sites/bga/findings/{found['CVE-2021-44228'].id}")).json()
    (module,) = log4shell["rapid7_content"]["exploits"]
    assert (module["id"], module["module_type"], module["check"], module["rank"]) == (
        "auxiliary/scanner/http/log4shell_scanner",
        "auxiliary",
        False,
        "normal",
    )
    beyondtrust = (await client.get(f"/api/sites/bga/findings/{found['CVE-2026-102764'].id}")).json()
    (post,) = beyondtrust["rapid7_content"]["posts"]
    assert post["kind"] == "etr" and post["link"].startswith("https://www.rapid7.com/")

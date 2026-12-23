"""Shared fixtures.

Tests marked ``db`` need PostgreSQL. Point ``TEST_DATABASE_URL`` at a scratch
server with a superuser account (``scripts/dev-db.sh url``); without it they
are skipped. Each test session creates its own database, migrates it with the
real migrations, and drops it at the end.
"""

from __future__ import annotations

import asyncio
import os
import time
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import psycopg
import pyotp
import pytest
from hypothesis import settings as hypothesis_settings
from hypothesis.database import DirectoryBasedExampleDatabase
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from bgk_vuln_radar.core.db import create_engine, create_sessionmaker
from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.matching import engine as matching

TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
APP_ROLE = "radar_app_test"
FIXTURES = Path(__file__).parent / "fixtures"

if os.environ.get("HYPOTHESIS_DATABASE_DIR"):
    hypothesis_settings.register_profile(
        "local", database=DirectoryBasedExampleDatabase(os.environ["HYPOTHESIS_DATABASE_DIR"])
    )
    hypothesis_settings.load_profile("local")


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--live", action="store_true", help="also run tests against the real upstream feeds")


#: The test files that run a matching. Their tests run twice: with a site's software in one batch, as the
#: small sites of the tests always are, and with every entry in a batch of its own. What a matching finds,
#: resolves and reports as news must not depend on how the site was cut (``matching/engine.py``).
MATCHING_TESTS = frozenset(
    {
        "test_added_software",
        "test_bsi_wid",
        "test_euvd_and_nuclei",
        "test_exploitdb",
        "test_findings_api",
        "test_findings_by_software",
        "test_identity_resolution",
        "test_inventory_api",
        "test_mail",
        "test_matching",
        "test_metasploit_and_blog",
        "test_msrc",
        "test_nvd_data",
        "test_radar",
        "test_rapid7_coverage",
        "test_rapid7_gaps",
        "test_rapid7_import",
        "test_teams",
        "test_triage",
    }
)


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    if metafunc.module.__name__.rpartition(".")[2] in MATCHING_TESTS:
        metafunc.parametrize("batches", ["site", "entry"], indirect=True, ids=["one batch", "a batch per entry"])


@pytest.fixture(autouse=True)
def batches(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """How the matching cuts a site's software into batches (``MATCHING_TESTS``)."""
    if getattr(request, "param", "site") == "entry":
        monkeypatch.setattr(matching, "_BATCH_ENTRIES", 1)


class Recorded:
    """Stands in for a module's ``log``: keeps what was logged as (level, event, fields)."""

    def __init__(self) -> None:
        self.events: list[tuple[str, str, dict[str, Any]]] = []

    def __getattr__(self, level: str) -> Callable[..., None]:
        def record(event: str, **fields: Any) -> None:
            self.events.append((level, event, fields))

        return record


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    for item in items:
        if "db" in item.keywords and not TEST_DATABASE_URL:
            item.add_marker(pytest.mark.skip(reason="TEST_DATABASE_URL is not set"))
        if "live" in item.keywords and not config.getoption("--live"):
            item.add_marker(pytest.mark.skip(reason="needs --live"))


def make_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "environment": "test",
        "public_url": "https://radar.test",
        "app_secret_key": "test-secret-key-" + "x" * 40,
        "database_url": "postgresql+psycopg://user:pass@localhost/none",
        "db_app_role": APP_ROLE,
        "log_json": False,
    }
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


def _libpq(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    """A freshly migrated database for this test session."""
    if not TEST_DATABASE_URL:
        pytest.skip("TEST_DATABASE_URL is not set")
    from alembic import command

    from bgk_vuln_radar.cli import alembic_config
    from bgk_vuln_radar.core.dbroles import apply_grants

    admin = make_url(TEST_DATABASE_URL)
    name = f"radar_test_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(_libpq(TEST_DATABASE_URL), autocommit=True) as conn:
        conn.execute(f'CREATE DATABASE "{name}"')
        conn.execute(
            f"DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{APP_ROLE}') "
            f"THEN CREATE ROLE {APP_ROLE} NOLOGIN; END IF; END $$"
        )
    url = admin.set(database=name).render_as_string(hide_password=False)
    settings = make_settings(database_url=url)
    command.upgrade(alembic_config(settings), "head")  # type: ignore[arg-type]

    async def grant() -> None:
        engine = create_engine(settings)
        async with engine.begin() as conn:
            await apply_grants(conn, APP_ROLE)
        await engine.dispose()

    asyncio.run(grant())
    yield url
    with psycopg.connect(_libpq(TEST_DATABASE_URL), autocommit=True) as conn:
        conn.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.fixture(scope="session")
def settings(database_url: str) -> Settings:
    return make_settings(database_url=database_url)


@pytest.fixture
async def engine(settings: Settings) -> AsyncIterator[AsyncEngine]:
    engine = create_engine(settings)
    yield engine
    await engine.dispose()


@pytest.fixture
async def sessionmaker(engine: AsyncEngine) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    # Every db test starts from empty tables. Triggers are switched off for the
    # cleanup only, so the append-only audit log can be emptied too.
    async with engine.begin() as conn:
        await conn.execute(text("SET LOCAL session_replication_role = replica"))
        tables = (
            await conn.execute(
                text(
                    "SELECT string_agg(quote_ident(tablename), ', ') FROM pg_tables "
                    "WHERE schemaname = 'public' AND tablename <> 'alembic_version'"
                )
            )
        ).scalar_one()
        await conn.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
    yield create_sessionmaker(engine)


@dataclass
class LocalAdmin:
    id: uuid.UUID
    username: str
    password: str
    totp_secret: str
    _last_step: int | None = None

    def next_code(self) -> str:
        """A fresh TOTP code. Each login needs a time step not used before.

        The server accepts the previous, current and next step. The previous one
        is taken only while more than two seconds of the window remain: a step
        boundary passing while the login is checked would make it too old. When
        the next step is used up too, this waits for the following window.
        """
        totp = pyotp.TOTP(self.totp_secret)
        now = time.time()
        current = totp.timecode(datetime.fromtimestamp(now, UTC))
        earliest = current - 1 if totp.interval - now % totp.interval > 2 else current
        step = earliest if self._last_step is None else max(earliest, self._last_step + 1)
        if step > current + 1:
            # In the following window, this step is the "next" one the server accepts.
            time.sleep(totp.interval - time.time() % totp.interval + 0.05)
        self._last_step = step
        return totp.generate_otp(step)


@pytest.fixture
async def make_admin(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings) -> Callable[..., object]:
    from bgk_vuln_radar.auth.accounts import create_local_user, set_local_credentials
    from bgk_vuln_radar.core.security import new_totp_secret

    async def make(
        username: str = "breakglass", password: str = "correct horse battery staple", *, is_admin: bool = True
    ) -> LocalAdmin:
        """A local account that has finished its setup (password and TOTP set)."""
        async with sessionmaker() as db:
            user = await create_local_user(db, username=username, display_name=username.title(), is_admin=is_admin)
            secret = new_totp_secret()
            set_local_credentials(settings, user, password=password, totp_secret=secret, step=0)
            await db.commit()
            return LocalAdmin(user.id, username, password, secret)

    return make


@pytest.fixture
def oidc_handler() -> dict[str, Callable[[httpx.Request], httpx.Response]]:
    """Routes of a fake IdP, by path. Tests fill in what they need."""
    return {}


@pytest.fixture
def settings_overrides() -> dict[str, object]:
    """Override in a test module to change the api's settings (e.g. enable OIDC)."""
    return {}


@pytest.fixture
def app_settings(settings: Settings, settings_overrides: dict[str, object]) -> Settings:
    return settings.model_copy(update=settings_overrides)


@pytest.fixture
async def client(
    app_settings: Settings,
    sessionmaker: async_sessionmaker[AsyncSession],
    oidc_handler: dict[str, Callable[[httpx.Request], httpx.Response]],
) -> AsyncIterator[httpx.AsyncClient]:
    """The api over ASGI, with lifespan, as seen from a browser at https://radar.test."""
    from bgk_vuln_radar.api.app import create_app

    def idp(request: httpx.Request) -> httpx.Response:
        handler = oidc_handler.get(request.url.path)
        return handler(request) if handler else httpx.Response(404)

    oidc_http = httpx.AsyncClient(transport=httpx.MockTransport(idp))
    app = create_app(app_settings, oidc_http=oidc_http)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=("203.0.113.10", 50000))
        async with httpx.AsyncClient(transport=transport, base_url="https://radar.test") as http:
            http.app = app  # type: ignore[attr-defined]
            yield http
    await oidc_http.aclose()


async def login(client: httpx.AsyncClient, admin: LocalAdmin) -> dict[str, object]:
    """Sign in as a local admin; returns the session info (with csrf_token)."""
    response = await client.post(
        "/api/auth/local/login",
        json={"username": admin.username, "password": admin.password, "totp": admin.next_code()},
    )
    assert response.status_code == 200, response.text
    body: dict[str, object] = response.json()
    return body


async def sign_in_as(
    client: httpx.AsyncClient,
    sessionmaker: async_sessionmaker[AsyncSession],
    settings: Settings,
    *,
    name: str,
    site_roles: dict[str, str] | None = None,
    team_roles: dict[str, str] | None = None,
) -> str:
    """Create an IdP account with manual roles and sign the client in as it.

    Args:
        site_roles: Role per site slug.
        team_roles: Role per team, as ``"<site>/<team>"``.

    Returns:
        The CSRF token of the new session.
    """
    from sqlalchemy import select

    from bgk_vuln_radar.auth.sessions import SESSION_COOKIE, create_session
    from bgk_vuln_radar.models import AppUser, Site, SiteMember, Team, TeamMember

    async with sessionmaker() as db:
        user = AppUser(auth_source="oidc", issuer="https://idp.test", subject=name, display_name=name)
        db.add(user)
        await db.flush()
        for slug, role in (site_roles or {}).items():
            site_id = await db.scalar(select(Site.id).where(Site.slug == slug))
            db.add(SiteMember(site_id=site_id, user_id=user.id, source="manual", role=role))
        for key, role in (team_roles or {}).items():
            site_slug, team_slug = key.split("/")
            team_id = await db.scalar(
                select(Team.id)
                .join(Site, Site.id == Team.site_id)
                .where(Site.slug == site_slug, Team.slug == team_slug)
            )
            db.add(TeamMember(team_id=team_id, user_id=user.id, source="manual", role=role))
        token, session = create_session(db, user, settings, ip=None, user_agent="pytest")
        await db.commit()
    client.cookies.set(SESSION_COOKIE, token, domain="radar.test")
    return session.csrf_token


async def create_site(sessionmaker: async_sessionmaker[AsyncSession], slug: str, name: str = "") -> uuid.UUID:
    from bgk_vuln_radar.models import Site

    async with sessionmaker() as db:
        site = Site(slug=slug, name=name or slug.upper())
        db.add(site)
        await db.commit()
        return site.id


async def create_team(
    sessionmaker: async_sessionmaker[AsyncSession], site_id: uuid.UUID, slug: str, name: str = ""
) -> uuid.UUID:
    from bgk_vuln_radar.models import Team

    async with sessionmaker() as db:
        team = Team(site_id=site_id, slug=slug, name=name or slug.title())
        db.add(team)
        await db.commit()
        return team.id

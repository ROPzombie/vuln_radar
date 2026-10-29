"""Guarantees the database itself gives, independent of the application code."""

from __future__ import annotations

import psycopg
import pytest
from alembic import command
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from bgk_vuln_radar.cli import alembic_config
from bgk_vuln_radar.core import audit
from bgk_vuln_radar.core.schema import differences

from conftest import APP_ROLE, _libpq, make_settings

pytestmark = pytest.mark.db


async def test_audit_log_refuses_changes_even_for_the_owner(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    async with sessionmaker() as db:
        audit.record(db, "test.entry", actor=None)
        await db.commit()
        for statement in ("UPDATE audit_log SET action = 'x'", "DELETE FROM audit_log", "TRUNCATE audit_log"):
            with pytest.raises(DBAPIError, match="append-only"):
                await db.execute(text(statement))
            await db.rollback()


async def test_app_role_can_add_but_not_remove_audit_entries(engine: AsyncEngine) -> None:
    async with engine.connect() as conn:
        await conn.execute(text(f"SET ROLE {APP_ROLE}"))
        await conn.execute(text("INSERT INTO audit_log (at, action, details) VALUES (now(), 'test.entry', '{}')"))
        with pytest.raises(DBAPIError, match="permission denied"):
            await conn.execute(text("DELETE FROM audit_log"))
        await conn.rollback()


async def test_app_role_cannot_change_the_schema(engine: AsyncEngine) -> None:
    async with engine.connect() as conn:
        await conn.execute(text(f"SET ROLE {APP_ROLE}"))
        with pytest.raises(DBAPIError, match="permission denied"):
            await conn.execute(text("CREATE TABLE intruder (id int)"))
        await conn.rollback()


async def test_app_role_can_use_the_job_queue(engine: AsyncEngine) -> None:
    async with engine.connect() as conn:
        await conn.execute(text(f"SET ROLE {APP_ROLE}"))
        count = await conn.scalar(text("SELECT count(*) FROM procrastinate_jobs"))
        assert count == 0
        await conn.rollback()


async def test_the_schema_matches_the_models(engine: AsyncEngine) -> None:
    async with engine.connect() as conn:
        assert await conn.run_sync(differences) == ([], [])


async def test_a_missing_column_is_found(engine: AsyncEngine) -> None:
    """2026-10-25: ``site_match.feeds`` went into migration 0008 after 0008 had run on dcvmcp01."""
    async with engine.connect() as conn:
        await conn.execute(text("ALTER TABLE site_match DROP COLUMN feeds"))
        missing, other = await conn.run_sync(differences)
        await conn.rollback()
    assert (missing, other) == (["add_column: column site_match.feeds"], [])


def test_migration_0011_adds_the_column_where_0008_did_not(database_url: str) -> None:
    config = alembic_config(make_settings(database_url=database_url))
    try:
        with psycopg.connect(_libpq(database_url), autocommit=True) as conn:
            conn.execute("ALTER TABLE site_match DROP COLUMN feeds")
        command.stamp(config, "0010")  # type: ignore[arg-type]
        command.upgrade(config, "0011")  # type: ignore[arg-type]
        with psycopg.connect(_libpq(database_url), autocommit=True) as conn:
            row = conn.execute(
                "SELECT data_type, is_nullable, column_default FROM information_schema.columns "
                "WHERE table_name = 'site_match' AND column_name = 'feeds'"
            ).fetchone()
        assert row == ("ARRAY", "NO", None)
    finally:  # the other tests share this database
        with psycopg.connect(_libpq(database_url), autocommit=True) as conn:
            conn.execute("ALTER TABLE site_match ADD COLUMN IF NOT EXISTS feeds varchar(40)[] NOT NULL DEFAULT '{}'")
            conn.execute("ALTER TABLE site_match ALTER COLUMN feeds DROP DEFAULT")
        command.stamp(config, "head")  # type: ignore[arg-type]

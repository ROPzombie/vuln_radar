"""Guarantees the database itself gives, independent of the application code."""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from bgk_vuln_radar.core import audit

from conftest import APP_ROLE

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

"""Privileges of the application role, (re)applied by ``bgk-vuln-radar migrate``.

Migrations run as the owner role. The api and the workers connect as the
application role, which may read and write rows but not change the schema,
and may only add to the audit log.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection


async def apply_grants(conn: AsyncConnection, app_role: str) -> bool:
    """Grant ``app_role`` what it needs on everything that exists now.

    Idempotent; run after every migration. ``app_role`` must already be a
    validated SQL identifier (``Settings.db_app_role``).

    Returns:
        False if the role does not exist (single-role development setups).
    """
    exists = await conn.scalar(text("SELECT 1 FROM pg_roles WHERE rolname = :role"), {"role": app_role})
    if not exists:
        return False
    role = conn.dialect.identifier_preparer.quote(app_role)
    for statement in (
        f"GRANT USAGE ON SCHEMA public TO {role}",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role}",
        f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role}",
        f"GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO {role}",
        # Append-only, also enforced by a trigger (see the first migration).
        f"REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM {role}",
        f"REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON alembic_version FROM {role}",
    ):
        await conn.execute(text(statement))
    return True

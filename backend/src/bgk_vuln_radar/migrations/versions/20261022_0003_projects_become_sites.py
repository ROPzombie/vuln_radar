"""projects become sites

A site (central hosting, BGA, ...) is the boundary between the radar's data
sets. Renames tables, columns, constraints and indexes; rows, grants and the
audit log stay as they are.

Revision ID: 0003
Revises: 0002
Create Date: 2026-10-22 16:05:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# (table after the table rename, old constraint name, new constraint name).
# Renaming a primary key or unique constraint renames its index too.
_CONSTRAINTS = (
    ("site", "pk_project", "pk_site"),
    ("site", "uq_project_slug", "uq_site_slug"),
    ("site", "ck_project_slug", "ck_site_slug"),
    ("site_member", "pk_project_member", "pk_site_member"),
    ("site_member", "ck_project_member_role", "ck_site_member_role"),
    ("site_member", "ck_project_member_source", "ck_site_member_source"),
    ("site_member", "fk_project_member_project_id_project", "fk_site_member_site_id_site"),
    ("site_member", "fk_project_member_user_id_app_user", "fk_site_member_user_id_app_user"),
)


def _rename_not_null(old: str, new: str) -> None:
    """PostgreSQL 18 names NOT NULL constraints after table and column (``project_slug_not_null``)."""
    op.execute(f"""
        DO $$
        DECLARE c record;
        BEGIN
            FOR c IN SELECT conrelid::regclass AS tab, conname FROM pg_constraint
                     WHERE contype = 'n' AND conrelid IN ('site'::regclass, 'site_member'::regclass)
                       AND conname LIKE '{old}%'
            LOOP
                EXECUTE format('ALTER TABLE %s RENAME CONSTRAINT %I TO %I',
                               c.tab, c.conname, replace(c.conname, '{old}', '{new}'));
            END LOOP;
        END $$
    """)  # noqa: S608 - fixed literals from this file only


def upgrade() -> None:
    op.rename_table("project", "site")
    op.rename_table("project_member", "site_member")
    op.alter_column("site_member", "project_id", new_column_name="site_id")
    op.alter_column("audit_log", "project_id", new_column_name="site_id")
    for table, old, new in _CONSTRAINTS:
        op.execute(f"ALTER TABLE {table} RENAME CONSTRAINT {old} TO {new}")
    _rename_not_null("project", "site")
    op.execute("ALTER INDEX ix_audit_log_project_id RENAME TO ix_audit_log_site_id")


def downgrade() -> None:
    op.execute("ALTER INDEX ix_audit_log_site_id RENAME TO ix_audit_log_project_id")
    _rename_not_null("site", "project")
    for table, old, new in _CONSTRAINTS:
        op.execute(f"ALTER TABLE {table} RENAME CONSTRAINT {new} TO {old}")
    op.alter_column("audit_log", "site_id", new_column_name="project_id")
    op.alter_column("site_member", "site_id", new_column_name="project_id")
    op.rename_table("site_member", "project_member")
    op.rename_table("site", "project")

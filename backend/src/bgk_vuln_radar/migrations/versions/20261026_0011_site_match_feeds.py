"""site_match.feeds where it is missing

Migration 0008 got this column after it had run on dcvmcp01 (2026-10-25), so
databases migrated before that lack it, and every matching failed on it. Added
where missing, empty: the next matching counts nothing as news that only the
feeds known to it decide, and records them for the matchings after it.

Revision ID: 0011
Revises: 0010
Create Date: 2026-10-26 17:05:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TABLE site_match ADD COLUMN IF NOT EXISTS feeds varchar(40)[] NOT NULL DEFAULT '{}'")
    op.execute("ALTER TABLE site_match ALTER COLUMN feeds DROP DEFAULT")


def downgrade() -> None:
    """The column belongs to migration 0008."""

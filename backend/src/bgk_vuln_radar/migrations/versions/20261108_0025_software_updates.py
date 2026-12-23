"""software updates

An entry the Rapid7 import sees with another version of the same product on the
same platform and exposure is the same software, updated: it keeps its row and
its findings with their triage. The row remembers the version it replaced; the
import report counts the updates.

Revision ID: 0025
Revises: 0024
Create Date: 2026-11-08 18:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0025"
down_revision: str | None = "0024"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("software", sa.Column("replaced_version", sa.String(length=200), nullable=True))
    op.add_column("software", sa.Column("replaced_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("inventory_import", sa.Column("replaced", sa.Integer(), nullable=False, server_default="0"))


def downgrade() -> None:
    op.drop_column("inventory_import", "replaced")
    op.drop_column("software", "replaced_at")
    op.drop_column("software", "replaced_version")

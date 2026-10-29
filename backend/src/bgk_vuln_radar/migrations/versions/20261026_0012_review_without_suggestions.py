"""review queue without suggestions

The fuzzy suggestions of migration 0010's review queue were mostly wrong on
BGK's software; the Mapping review searches products instead.

Revision ID: 0012
Revises: 0011
Create Date: 2026-10-26 18:10:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0012"
down_revision: str | None = "0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_column("identity_review", "suggestions")
    op.drop_column("identity_gap", "suggestions")


def downgrade() -> None:
    for table in ("identity_review", "identity_gap"):
        op.add_column(
            table,
            sa.Column(
                "suggestions",
                postgresql.JSONB(astext_type=sa.Text()),
                server_default=sa.text("'[]'::jsonb"),
                nullable=False,
            ),
        )

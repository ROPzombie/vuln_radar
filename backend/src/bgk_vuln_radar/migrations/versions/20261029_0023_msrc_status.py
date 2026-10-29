"""msrc status

Microsoft's exploit status per CVE from its Security Update Guide: exploited (a
P1, like KEV), publicly disclosed, and how likely exploitation is.

Revision ID: 0023
Revises: 0022
Create Date: 2026-10-29 13:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0023"
down_revision: str | None = "0022"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "msrc_status",
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("exploited", sa.Boolean(), nullable=False),
        sa.Column("publicly_disclosed", sa.Boolean(), nullable=False),
        sa.Column("exploitability", sa.String(length=40), nullable=False),
        sa.Column("month", sa.String(length=8), nullable=False),
        sa.PrimaryKeyConstraint("cve_id", name=op.f("pk_msrc_status")),
    )


def downgrade() -> None:
    op.drop_table("msrc_status")

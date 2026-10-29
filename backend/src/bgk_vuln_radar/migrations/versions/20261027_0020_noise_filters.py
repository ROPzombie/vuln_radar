"""noise filters

The kinds of software Rapid7 reports that a site leaves out of matching, by
Rapid7's type and family: Microsoft Store apps and browser add-ons for every
site, until its owners say otherwise.

Revision ID: 0020
Revises: 0019
Create Date: 2026-10-27 23:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0020"
down_revision: str | None = "0019"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

DEFAULTS = (
    '[{"type": "Application Management", "family": "Intune Store App"}, {"type": "Browser Add-On", "family": ""}]'
)


def upgrade() -> None:
    op.add_column(
        "site",
        sa.Column("noise_filter", postgresql.JSONB(), nullable=False, server_default=sa.text(f"'{DEFAULTS}'::jsonb")),
    )


def downgrade() -> None:
    op.drop_column("site", "noise_filter")

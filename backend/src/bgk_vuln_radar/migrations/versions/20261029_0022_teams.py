"""teams

Cards in a Microsoft Teams channel (notify/teams.py): the log of the posts, and
when each P1 event was posted.

Revision ID: 0022
Revises: 0021
Create Date: 2026-10-29 11:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0022"
down_revision: str | None = "0021"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("finding_event", sa.Column("posted_at", sa.DateTime(timezone=True), nullable=True))
    op.create_table(
        "teams_post",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column("site_id", sa.Uuid(), nullable=True),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("period_from", sa.DateTime(timezone=True), nullable=True),
        sa.Column("period_to", sa.DateTime(timezone=True), nullable=False),
        sa.Column("counts", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("kind IN ('digest', 'alert', 'test')", name=op.f("ck_teams_post_kind")),
        sa.CheckConstraint("status IN ('sent', 'failed', 'empty')", name=op.f("ck_teams_post_status")),
        sa.ForeignKeyConstraint(["site_id"], ["site.id"], name=op.f("fk_teams_post_site_id_site"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_teams_post")),
    )
    op.create_index("ix_teams_post_site", "teams_post", ["site_id", "kind", "created_at"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_teams_post_site", table_name="teams_post")
    op.drop_table("teams_post")
    op.drop_column("finding_event", "posted_at")

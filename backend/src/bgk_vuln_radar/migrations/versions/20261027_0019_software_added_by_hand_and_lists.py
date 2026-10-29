"""software added by hand and lists

Software Rapid7 does not see (appliances): entries added by hand, with a note
and a day to confirm them, and lists imported from files, each owned by a team
or none. Who added or changed an entry, and when: the matching after it lists
its new findings without news.

Revision ID: 0019
Revises: 0018
Create Date: 2026-10-27 20:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0019"
down_revision: str | None = "0018"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("inventory_source", sa.Column("team_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        op.f("fk_inventory_source_team_id_team"), "inventory_source", "team", ["team_id"], ["id"], ondelete="SET NULL"
    )
    op.add_column("inventory_import", sa.Column("imported_by", sa.String(length=200), nullable=True))
    op.add_column("software", sa.Column("notes", sa.Text(), nullable=True))
    op.add_column("software", sa.Column("review_by", sa.Date(), nullable=True))
    op.add_column("software", sa.Column("changed_by", sa.String(length=200), nullable=True))
    op.add_column("software", sa.Column("changed_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("software", "changed_at")
    op.drop_column("software", "changed_by")
    op.drop_column("software", "review_by")
    op.drop_column("software", "notes")
    op.drop_column("inventory_import", "imported_by")
    op.drop_constraint(op.f("fk_inventory_source_team_id_team"), "inventory_source", type_="foreignkey")
    op.drop_column("inventory_source", "team_id")

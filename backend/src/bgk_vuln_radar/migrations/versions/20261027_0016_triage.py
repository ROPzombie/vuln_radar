"""triage

Who gave a finding its status in triage and when, and the last day of an
accepted risk (at most six months ahead); a finding whose acceptance ran out
gets the event ``review``, so that the next digest names it.

Revision ID: 0016
Revises: 0015
Create Date: 2026-10-27 12:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0016"
down_revision: str | None = "0015"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("finding", sa.Column("triaged_by", sa.String(length=200), nullable=True))
    op.add_column("finding", sa.Column("triaged_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("finding", sa.Column("review_by", sa.Date(), nullable=True))
    op.drop_constraint(op.f("ck_finding_event_kind"), "finding_event", type_="check")
    op.create_check_constraint(
        op.f("ck_finding_event_kind"), "finding_event", "kind IN ('new', 'reopened', 'raised', 'review')"
    )


def downgrade() -> None:
    op.execute("DELETE FROM finding_event WHERE kind = 'review'")
    op.drop_constraint(op.f("ck_finding_event_kind"), "finding_event", type_="check")
    op.create_check_constraint(op.f("ck_finding_event_kind"), "finding_event", "kind IN ('new', 'reopened', 'raised')")
    op.drop_column("finding", "review_by")
    op.drop_column("finding", "triaged_at")
    op.drop_column("finding", "triaged_by")

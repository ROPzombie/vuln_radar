"""fix and detected events

Two more kinds of news: ``fix`` (a fix is named now for a finding without one)
and ``detected`` (InsightVM detects a finding now; the radar shows it, the mails
do not).

Revision ID: 0018
Revises: 0017
Create Date: 2026-10-27 16:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0018"
down_revision: str | None = "0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_constraint(op.f("ck_finding_event_kind"), "finding_event", type_="check")
    op.create_check_constraint(
        op.f("ck_finding_event_kind"),
        "finding_event",
        "kind IN ('new', 'reopened', 'raised', 'review', 'fix', 'detected')",
    )


def downgrade() -> None:
    op.execute("DELETE FROM finding_event WHERE kind IN ('fix', 'detected')")
    op.drop_constraint(op.f("ck_finding_event_kind"), "finding_event", type_="check")
    op.create_check_constraint(
        op.f("ck_finding_event_kind"), "finding_event", "kind IN ('new', 'reopened', 'raised', 'review')"
    )

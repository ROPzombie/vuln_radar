"""nvd status

NVD's status of each CVE (``Analyzed``, ``Awaiting Analysis``, ``Deferred``,
...), from the NVD feed. Its scores and CPE configurations go into the
existing ``vuln_metric`` and ``vuln_affected`` under the feed ``nvd``.

Revision ID: 0014
Revises: 0013
Create Date: 2026-10-26 20:40:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0014"
down_revision: str | None = "0013"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("vulnerability", sa.Column("nvd_status", sa.String(length=32), nullable=True))


def downgrade() -> None:
    op.drop_column("vulnerability", "nvd_status")

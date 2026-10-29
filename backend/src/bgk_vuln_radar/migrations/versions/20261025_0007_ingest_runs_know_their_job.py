"""ingest runs know their job

Each feed run records the queue job that does it. When a worker dies in the
middle of a run, the job's recovery frees the source only if that job's run
still holds it, never a run started since (on the command line, say).

Revision ID: 0007
Revises: 0006
Create Date: 2026-10-25 10:12:08.413950
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("ingest_run", sa.Column("job_id", sa.BigInteger(), nullable=True))


def downgrade() -> None:
    op.drop_column("ingest_run", "job_id")

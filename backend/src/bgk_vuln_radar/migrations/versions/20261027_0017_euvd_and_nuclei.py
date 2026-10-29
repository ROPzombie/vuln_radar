"""euvd and nuclei

ENISA's EU Vulnerability Database (the EUVD ID of each CVE, and since when ENISA
lists it as exploited: a P1 like CISA KEV) and ProjectDiscovery's Nuclei
templates (a public exploit: a P2 like Metasploit and Exploit-DB).

Revision ID: 0017
Revises: 0016
Create Date: 2026-10-27 14:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0017"
down_revision: str | None = "0016"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "euvd_entry",
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("euvd_id", sa.String(length=32), nullable=False),
        sa.Column("exploited_since", sa.Date(), nullable=True),
        sa.PrimaryKeyConstraint("cve_id", name=op.f("pk_euvd_entry")),
    )
    op.create_index("ix_euvd_entry_euvd_id", "euvd_entry", ["euvd_id"], unique=False)
    op.create_table(
        "nuclei_template",
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("path", sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint("cve_id", name=op.f("pk_nuclei_template")),
    )


def downgrade() -> None:
    op.drop_table("nuclei_template")
    op.drop_index("ix_euvd_entry_euvd_id", table_name="euvd_entry")
    op.drop_table("euvd_entry")

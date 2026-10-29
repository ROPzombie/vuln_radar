"""rapid7 coverage

InsightVM's vulnerability definitions with the CVEs they name, and Rapid7's
detections per site and team: the CVE, the Rapid7 vulnerability IDs, the
number of machines and the first-found time. No machine is stored.

Revision ID: 0009
Revises: 0008
Create Date: 2026-10-25 16:02:17.540911
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "rapid7_vulnerability",
        sa.Column("id", sa.String(length=200), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("cvss_v3_score", sa.Float(), nullable=True),
        sa.Column("added", sa.Date(), nullable=True),
        sa.Column("modified", sa.Date(), nullable=True),
        sa.Column("published", sa.Date(), nullable=True),
        sa.Column("categories", postgresql.ARRAY(sa.String(length=200)), nullable=False),
        sa.Column("exploits", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_rapid7_vulnerability")),
    )
    op.create_table(
        "rapid7_vulnerability_cve",
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("rapid7_id", sa.String(length=200), nullable=False),
        sa.ForeignKeyConstraint(
            ["rapid7_id"],
            ["rapid7_vulnerability.id"],
            name=op.f("fk_rapid7_vulnerability_cve_rapid7_id_rapid7_vulnerability"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("cve_id", "rapid7_id", name=op.f("pk_rapid7_vulnerability_cve")),
    )
    op.create_index("ix_rapid7_vulnerability_cve_rapid7_id", "rapid7_vulnerability_cve", ["rapid7_id"], unique=False)
    op.create_table(
        "rapid7_detection",
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("rapid7_ids", postgresql.ARRAY(sa.String(length=200)), nullable=False),
        sa.Column("machines", sa.Integer(), nullable=False),
        sa.Column("first_found", sa.DateTime(timezone=True), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_rapid7_detection_site_id_site"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("site_id", "cve_id", name=op.f("pk_rapid7_detection")),
    )
    op.create_index("ix_rapid7_detection_cve_id", "rapid7_detection", ["cve_id"], unique=False)
    op.create_table(
        "rapid7_detection_team",
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("team_id", sa.Uuid(), nullable=False),
        sa.Column("rapid7_ids", postgresql.ARRAY(sa.String(length=200)), nullable=False),
        sa.Column("machines", sa.Integer(), nullable=False),
        sa.Column("first_found", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["site_id", "cve_id"],
            ["rapid7_detection.site_id", "rapid7_detection.cve_id"],
            name="fk_rapid7_detection_team_detection",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["team_id"], ["team.id"], name=op.f("fk_rapid7_detection_team_team_id_team"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("site_id", "cve_id", "team_id", name=op.f("pk_rapid7_detection_team")),
    )


def downgrade() -> None:
    op.drop_table("rapid7_detection_team")
    op.drop_index("ix_rapid7_detection_cve_id", table_name="rapid7_detection")
    op.drop_table("rapid7_detection")
    op.drop_index("ix_rapid7_vulnerability_cve_rapid7_id", table_name="rapid7_vulnerability_cve")
    op.drop_table("rapid7_vulnerability_cve")
    op.drop_table("rapid7_vulnerability")

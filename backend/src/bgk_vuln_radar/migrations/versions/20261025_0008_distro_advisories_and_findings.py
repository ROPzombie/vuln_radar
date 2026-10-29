"""distro advisories and findings

The distributions' own advisories (Ubuntu, Oracle Linux, AlmaLinux) join the
affected products under the key type ``distro``, with the advisory and the
distribution's rating. Ubuntu's advisories name source packages: a map from
the installed packages to them, its kernels and the CVEs of each kernel get
tables of their own. And the findings of each site, with its last matching.

Revision ID: 0008
Revises: 0007
Create Date: 2026-10-25 13:05:41.209113
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_constraint(op.f("ck_vuln_affected_key_type"), "vuln_affected", type_="check")
    op.create_check_constraint(
        op.f("ck_vuln_affected_key_type"), "vuln_affected", "key_type IN ('vp', 'cpe', 'purl', 'distro')"
    )
    op.add_column("vuln_affected", sa.Column("advisory", sa.String(length=200), nullable=True))
    op.add_column("vuln_affected", sa.Column("severity", sa.String(length=16), nullable=True))
    op.create_index("ix_vuln_affected_feed_advisory", "vuln_affected", ["feed", "advisory"], unique=False)

    op.create_table(
        "distro_package",
        sa.Column("release", sa.String(length=40), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("source", sa.String(length=200), nullable=False),
        sa.PrimaryKeyConstraint("release", "name", name=op.f("pk_distro_package")),
    )
    op.create_table(
        "distro_kernel",
        sa.Column("release", sa.String(length=40), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("version", sa.String(length=40), nullable=False),
        sa.Column("flavors", postgresql.ARRAY(sa.String(length=60)), nullable=False),
        sa.PrimaryKeyConstraint("release", "name", name=op.f("pk_distro_kernel")),
    )
    op.create_table(
        "kernel_affected",
        sa.Column("release", sa.String(length=40), nullable=False),
        sa.Column("kernel", sa.String(length=100), nullable=False),
        sa.Column("vuln_id", sa.String(length=64), nullable=False),
        sa.Column("fixed", sa.String(length=100), nullable=True),
        sa.Column("severity", sa.String(length=16), nullable=True),
        sa.ForeignKeyConstraint(
            ["vuln_id"], ["vulnerability.id"], name=op.f("fk_kernel_affected_vuln_id_vulnerability"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("release", "kernel", "vuln_id", name=op.f("pk_kernel_affected")),
    )
    op.create_index("ix_kernel_affected_vuln", "kernel_affected", ["vuln_id"], unique=False)

    op.create_table(
        "finding",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.Column("software_id", sa.Uuid(), nullable=True),
        sa.Column("vuln_id", sa.String(length=64), nullable=False),
        sa.Column("vendor", sa.String(length=300), nullable=False),
        sa.Column("product", sa.String(length=300), nullable=False),
        sa.Column("version", sa.String(length=200), nullable=False),
        sa.Column("platform", sa.String(length=200), nullable=False),
        sa.Column("verdict", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.String(length=16), nullable=False),
        sa.Column("priority", sa.String(length=2), nullable=False),
        sa.Column("priority_reason", sa.String(length=200), nullable=False),
        sa.Column("evidence", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("status_reason", sa.Text(), nullable=True),
        sa.Column("is_baseline", sa.Boolean(), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_matched", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("verdict IN ('affected', 'unknown')", name=op.f("ck_finding_verdict")),
        sa.CheckConstraint("confidence IN ('confirmed', 'probable', 'possible')", name=op.f("ck_finding_confidence")),
        sa.CheckConstraint("priority IN ('P1', 'P2', 'P3', 'P4')", name=op.f("ck_finding_priority")),
        sa.CheckConstraint(
            "status IN ('new', 'acknowledged', 'in_progress', 'mitigated', 'not_affected', 'risk_accepted', "
            "'resolved')",
            name=op.f("ck_finding_status"),
        ),
        sa.ForeignKeyConstraint(["site_id"], ["site.id"], name=op.f("fk_finding_site_id_site"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["software_id"], ["software.id"], name=op.f("fk_finding_software_id_software"), ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["vuln_id"], ["vulnerability.id"], name=op.f("fk_finding_vuln_id_vulnerability"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_finding")),
        sa.UniqueConstraint("site_id", "software_id", "vuln_id", name=op.f("uq_finding_site_id_software_id_vuln_id")),
    )
    op.create_index("ix_finding_site_status_priority", "finding", ["site_id", "status", "priority"], unique=False)
    op.create_index(op.f("ix_finding_software_id"), "finding", ["software_id"], unique=False)
    op.create_index(op.f("ix_finding_vuln_id"), "finding", ["vuln_id"], unique=False)
    op.create_table(
        "site_match",
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.Column("matched_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("software", sa.Integer(), nullable=False),
        sa.Column("findings", sa.Integer(), nullable=False),
        sa.Column("new", sa.Integer(), nullable=False),
        sa.Column("resolved", sa.Integer(), nullable=False),
        sa.Column("took_ms", sa.Integer(), nullable=False),
        sa.Column("feeds", postgresql.ARRAY(sa.String(length=40)), nullable=False),
        sa.ForeignKeyConstraint(["site_id"], ["site.id"], name=op.f("fk_site_match_site_id_site"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("site_id", name=op.f("pk_site_match")),
    )


def downgrade() -> None:
    op.drop_table("site_match")
    op.drop_index(op.f("ix_finding_vuln_id"), table_name="finding")
    op.drop_index(op.f("ix_finding_software_id"), table_name="finding")
    op.drop_index("ix_finding_site_status_priority", table_name="finding")
    op.drop_table("finding")
    op.drop_index("ix_kernel_affected_vuln", table_name="kernel_affected")
    op.drop_table("kernel_affected")
    op.drop_table("distro_kernel")
    op.drop_table("distro_package")
    op.drop_index("ix_vuln_affected_feed_advisory", table_name="vuln_affected")
    op.drop_column("vuln_affected", "severity")
    op.drop_column("vuln_affected", "advisory")
    op.execute("DELETE FROM vuln_affected WHERE key_type = 'distro'")
    op.drop_constraint(op.f("ck_vuln_affected_key_type"), "vuln_affected", type_="check")
    op.create_check_constraint(op.f("ck_vuln_affected_key_type"), "vuln_affected", "key_type IN ('vp', 'cpe', 'purl')")

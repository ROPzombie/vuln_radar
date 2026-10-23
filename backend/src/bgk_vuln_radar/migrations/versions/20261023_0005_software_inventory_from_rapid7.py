"""software inventory from rapid7

The Rapid7 import: runs, the asset-group catalog (counts only), exposure groups,
the asset groups of sites and teams, inventory sources and imports, and the
software entries of each site with their installations per team. No table
holds machines.

Revision ID: 0005
Revises: 0004
Create Date: 2026-10-23 10:59:35.292243
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "exposure_group",
        sa.Column("group_name", sa.String(length=200), nullable=False),
        sa.Column("exposure", sa.String(length=20), nullable=False),
        sa.CheckConstraint(
            "exposure IN ('internet-facing', 'dmz', 'internal')", name=op.f("ck_exposure_group_exposure")
        ),
        sa.PrimaryKeyConstraint("group_name", name=op.f("pk_exposure_group")),
    )
    op.create_table(
        "rapid7_group_set",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("groups", postgresql.ARRAY(sa.String(length=200)), nullable=False),
        sa.Column("machines", sa.Integer(), nullable=False),
        sa.Column("machines_with_software", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_rapid7_group_set")),
    )
    op.create_table(
        "rapid7_run",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("trigger", sa.String(length=200), nullable=False),
        sa.Column("software_export_id", sa.String(length=200), nullable=True),
        sa.Column("asset_export_id", sa.String(length=200), nullable=True),
        sa.Column("machines", sa.Integer(), nullable=True),
        sa.Column("installations", sa.Integer(), nullable=True),
        sa.Column("message", sa.Text(), nullable=True),
        sa.CheckConstraint("status IN ('running', 'done', 'failed')", name=op.f("ck_rapid7_run_status")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_rapid7_run")),
    )
    op.create_table(
        "inventory_source",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=10), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("kind IN ('rapid7', 'file', 'manual')", name=op.f("ck_inventory_source_kind")),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_inventory_source_site_id_site"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_inventory_source")),
        sa.UniqueConstraint("site_id", "kind", "name", name=op.f("uq_inventory_source_site_id_kind_name")),
    )
    op.create_table(
        "site_rapid7_group",
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.Column("group_name", sa.String(length=200), nullable=False),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_site_rapid7_group_site_id_site"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("site_id", "group_name", name=op.f("pk_site_rapid7_group")),
    )
    op.create_table(
        "inventory_import",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("rapid7_run_id", sa.BigInteger(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(length=10), nullable=False),
        sa.Column("is_baseline", sa.Boolean(), nullable=False),
        sa.Column("machines", sa.Integer(), nullable=False),
        sa.Column("machines_with_software", sa.Integer(), nullable=False),
        sa.Column("entries", sa.Integer(), nullable=False),
        sa.Column("added", sa.Integer(), nullable=False),
        sa.Column("removed", sa.Integer(), nullable=False),
        sa.Column("missing", sa.Integer(), nullable=False),
        sa.Column("coverage", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("message", sa.Text(), nullable=True),
        sa.CheckConstraint("status IN ('done', 'held', 'failed')", name=op.f("ck_inventory_import_status")),
        sa.ForeignKeyConstraint(
            ["rapid7_run_id"],
            ["rapid7_run.id"],
            name=op.f("fk_inventory_import_rapid7_run_id_rapid7_run"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["inventory_source.id"],
            name=op.f("fk_inventory_import_source_id_inventory_source"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_inventory_import")),
    )
    op.create_index(op.f("ix_inventory_import_rapid7_run_id"), "inventory_import", ["rapid7_run_id"], unique=False)
    op.create_index("ix_inventory_import_source_started", "inventory_import", ["source_id", "started_at"], unique=False)
    op.create_table(
        "software",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("key", sa.String(length=64), nullable=False),
        sa.Column("vendor", sa.String(length=300), nullable=False),
        sa.Column("product", sa.String(length=300), nullable=False),
        sa.Column("version", sa.String(length=200), nullable=False),
        sa.Column("family", sa.String(length=200), nullable=False),
        sa.Column("type", sa.String(length=100), nullable=False),
        sa.Column("platform", sa.String(length=200), nullable=False),
        sa.Column("os_family", sa.String(length=50), nullable=False),
        sa.Column("os_type", sa.String(length=50), nullable=False),
        sa.Column("exposure", sa.String(length=20), nullable=False),
        sa.Column("is_os", sa.Boolean(), nullable=False),
        sa.Column("installations", sa.Integer(), nullable=False),
        sa.Column("certainty", sa.Double(), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("missing_runs", sa.Integer(), nullable=False),
        sa.CheckConstraint(
            "exposure IN ('internet-facing', 'dmz', 'internal', 'unknown')", name=op.f("ck_software_exposure")
        ),
        sa.ForeignKeyConstraint(["site_id"], ["site.id"], name=op.f("fk_software_site_id_site"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["inventory_source.id"],
            name=op.f("fk_software_source_id_inventory_source"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_software")),
        sa.UniqueConstraint("source_id", "key", name=op.f("uq_software_source_id_key")),
    )
    op.create_index(op.f("ix_software_site_id"), "software", ["site_id"], unique=False)
    op.create_table(
        "team_rapid7_group",
        sa.Column("team_id", sa.Uuid(), nullable=False),
        sa.Column("group_name", sa.String(length=200), nullable=False),
        sa.ForeignKeyConstraint(
            ["team_id"], ["team.id"], name=op.f("fk_team_rapid7_group_team_id_team"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("team_id", "group_name", name=op.f("pk_team_rapid7_group")),
    )
    op.create_table(
        "software_team",
        sa.Column("software_id", sa.Uuid(), nullable=False),
        sa.Column("team_id", sa.Uuid(), nullable=False),
        sa.Column("installations", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(
            ["software_id"], ["software.id"], name=op.f("fk_software_team_software_id_software"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["team_id"], ["team.id"], name=op.f("fk_software_team_team_id_team"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("software_id", "team_id", name=op.f("pk_software_team")),
    )
    op.create_index(op.f("ix_software_team_team_id"), "software_team", ["team_id"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_software_team_team_id"), table_name="software_team")
    op.drop_table("software_team")
    op.drop_table("team_rapid7_group")
    op.drop_index(op.f("ix_software_site_id"), table_name="software")
    op.drop_table("software")
    op.drop_index("ix_inventory_import_source_started", table_name="inventory_import")
    op.drop_index(op.f("ix_inventory_import_rapid7_run_id"), table_name="inventory_import")
    op.drop_table("inventory_import")
    op.drop_table("site_rapid7_group")
    op.drop_table("inventory_source")
    op.drop_table("rapid7_run")
    op.drop_table("rapid7_group_set")
    op.drop_table("exposure_group")

"""identity resolution

The products the vulnerability data names, under their canonical names; each
site's mapping rules; and its review queue: software names that name no known
product, and products whose CVEs Rapid7 finds on the site's machines while no
software of the site maps to them. Each site's last matching records the
version of identity resolution it used.

Revision ID: 0010
Revises: 0009
Create Date: 2026-10-26 16:12:40.118237
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0010"
down_revision: str | None = "0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("site_match", sa.Column("identity", sa.Integer(), server_default="0", nullable=False))
    op.create_table(
        "product_name",
        sa.Column("vendor", sa.String(length=300), nullable=False),
        sa.Column("product", sa.String(length=300), nullable=False),
        sa.Column("key_type", sa.String(length=8), nullable=False),
        sa.Column("key", sa.String(length=400), nullable=False),
        sa.Column("shown_vendor", sa.Text(), nullable=False),
        sa.Column("shown_product", sa.Text(), nullable=False),
        sa.Column("cves", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("vendor", "product", "key_type", "key", name=op.f("pk_product_name")),
    )
    op.create_index("ix_product_name_vendor", "product_name", ["vendor"], unique=False)
    op.create_table(
        "mapping_rule",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.Column("vendor", sa.String(length=300), nullable=False),
        sa.Column("product", sa.String(length=300), nullable=False),
        sa.Column("any_version", sa.Boolean(), nullable=False),
        sa.Column("action", sa.String(length=8), nullable=False),
        sa.Column("keys", postgresql.ARRAY(sa.String(length=420)), nullable=False),
        sa.Column("shown_vendor", sa.Text(), nullable=False),
        sa.Column("shown_product", sa.Text(), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("action IN ('map', 'ignore')", name=op.f("ck_mapping_rule_action")),
        sa.ForeignKeyConstraint(
            ["created_by"], ["app_user.id"], name=op.f("fk_mapping_rule_created_by_app_user"), ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_mapping_rule_site_id_site"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_mapping_rule")),
        sa.UniqueConstraint(
            "site_id",
            "vendor",
            "product",
            "any_version",
            name=op.f("uq_mapping_rule_site_id_vendor_product_any_version"),
        ),
    )
    op.create_table(
        "identity_review",
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.Column("vendor", sa.String(length=300), nullable=False),
        sa.Column("product", sa.String(length=300), nullable=False),
        sa.Column("shown_vendor", sa.Text(), nullable=False),
        sa.Column("shown_product", sa.Text(), nullable=False),
        sa.Column("entries", sa.Integer(), nullable=False),
        sa.Column("installations", sa.Integer(), nullable=False),
        sa.Column("teams", postgresql.ARRAY(sa.Uuid()), nullable=False),
        sa.Column("suggestions", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_identity_review_site_id_site"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("site_id", "vendor", "product", name=op.f("pk_identity_review")),
    )
    op.create_table(
        "identity_gap",
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.Column("vendor", sa.String(length=300), nullable=False),
        sa.Column("product", sa.String(length=300), nullable=False),
        sa.Column("shown_vendor", sa.Text(), nullable=False),
        sa.Column("shown_product", sa.Text(), nullable=False),
        sa.Column("keys", postgresql.ARRAY(sa.String(length=420)), nullable=False),
        sa.Column("cves", sa.Integer(), nullable=False),
        sa.Column("machines", sa.Integer(), nullable=False),
        sa.Column("examples", postgresql.ARRAY(sa.String(length=32)), nullable=False),
        sa.Column("teams", postgresql.ARRAY(sa.Uuid()), nullable=False),
        sa.Column("suggestions", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_identity_gap_site_id_site"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("site_id", "vendor", "product", name=op.f("pk_identity_gap")),
    )


def downgrade() -> None:
    op.drop_table("identity_gap")
    op.drop_table("identity_review")
    op.drop_table("mapping_rule")
    op.drop_index("ix_product_name_vendor", table_name="product_name")
    op.drop_table("product_name")
    op.drop_column("site_match", "identity")

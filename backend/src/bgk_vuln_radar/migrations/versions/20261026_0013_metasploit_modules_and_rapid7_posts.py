"""metasploit modules and rapid7 posts

The Metasploit modules that name CVEs (from the framework's module metadata),
and Rapid7's blog posts on emergent threats and its own disclosures, each with
the CVEs it names. Of a post only its title, link, date and categories are
kept, not its text.

Revision ID: 0013
Revises: 0012
Create Date: 2026-10-26 19:43:34.953253
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0013"
down_revision: str | None = "0012"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "metasploit_module",
        sa.Column("fullname", sa.String(length=300), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("type", sa.String(length=20), nullable=False),
        sa.Column("rank", sa.Integer(), nullable=False),
        sa.Column("check", sa.Boolean(), nullable=False),
        sa.Column("disclosed", sa.Date(), nullable=True),
        sa.Column("modified", sa.DateTime(timezone=True), nullable=True),
        sa.Column("path", sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint("fullname", name=op.f("pk_metasploit_module")),
    )
    op.create_table(
        "rapid7_post",
        sa.Column("guid", sa.String(length=200), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("link", sa.Text(), nullable=False),
        sa.Column("published", sa.DateTime(timezone=True), nullable=True),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("categories", postgresql.ARRAY(sa.String(length=200)), nullable=False),
        sa.CheckConstraint("kind IN ('etr', 'disclosure')", name=op.f("ck_rapid7_post_kind")),
        sa.PrimaryKeyConstraint("guid", name=op.f("pk_rapid7_post")),
    )
    op.create_table(
        "metasploit_module_cve",
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("module", sa.String(length=300), nullable=False),
        sa.ForeignKeyConstraint(
            ["module"],
            ["metasploit_module.fullname"],
            name=op.f("fk_metasploit_module_cve_module_metasploit_module"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("cve_id", "module", name=op.f("pk_metasploit_module_cve")),
    )
    op.create_index("ix_metasploit_module_cve_module", "metasploit_module_cve", ["module"], unique=False)
    op.create_table(
        "rapid7_post_cve",
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("guid", sa.String(length=200), nullable=False),
        sa.ForeignKeyConstraint(
            ["guid"], ["rapid7_post.guid"], name=op.f("fk_rapid7_post_cve_guid_rapid7_post"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("cve_id", "guid", name=op.f("pk_rapid7_post_cve")),
    )
    op.create_index("ix_rapid7_post_cve_guid", "rapid7_post_cve", ["guid"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_rapid7_post_cve_guid", table_name="rapid7_post_cve")
    op.drop_table("rapid7_post_cve")
    op.drop_index("ix_metasploit_module_cve_module", table_name="metasploit_module_cve")
    op.drop_table("metasploit_module_cve")
    op.drop_table("rapid7_post")
    op.drop_table("metasploit_module")

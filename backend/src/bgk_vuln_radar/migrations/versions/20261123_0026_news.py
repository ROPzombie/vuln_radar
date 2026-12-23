"""security news

Articles of the IT security press and notices of authorities with the CVE IDs
they name, for the news board (``api/routes/news.py``). Never the texts.

Revision ID: 0026
Revises: 0025
Create Date: 2026-11-23 16:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0026"
down_revision: str | None = "0025"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "news_article",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("feed", sa.String(length=40), nullable=False),
        sa.Column("guid", sa.String(length=500), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("link", sa.Text(), nullable=False),
        sa.Column("published", sa.DateTime(timezone=True), nullable=True),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("language", sa.String(length=2), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("text_fetched", sa.Boolean(), nullable=False),
        sa.CheckConstraint("kind IN ('press', 'authority')", name="kind"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("feed", "guid", name="uq_news_article_feed_guid"),
    )
    op.create_index("ix_news_article_published", "news_article", ["published"])
    op.create_table(
        "news_article_cve",
        sa.Column("article_id", sa.Uuid(), nullable=False),
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.ForeignKeyConstraint(["article_id"], ["news_article.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("article_id", "cve_id"),
    )
    op.create_index("ix_news_article_cve_cve_id", "news_article_cve", ["cve_id"])


def downgrade() -> None:
    op.drop_table("news_article_cve")
    op.drop_index("ix_news_article_published", table_name="news_article")
    op.drop_table("news_article")

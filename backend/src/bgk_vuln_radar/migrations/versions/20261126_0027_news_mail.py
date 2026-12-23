"""news mail

The mail about new announcements of the news board, for those who ask: a switch
per user, shared mailboxes the admins keep, and what has been announced already
(by the entry's key, and for stories by their articles). ``mail_log`` records
these mails too (kind ``news``).

Revision ID: 0027
Revises: 0026
Create Date: 2026-11-26 17:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0027"
down_revision: str | None = "0026"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("app_user", sa.Column("news_mail", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_table(
        "news_mailbox",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column("address", sa.String(length=320), nullable=False),
        sa.Column("address_key", sa.String(length=320), nullable=False),
        sa.Column("language", sa.String(length=2), nullable=False, server_default="en"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("language IN ('en', 'de')", name=op.f("ck_news_mailbox_language")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_news_mailbox")),
        sa.UniqueConstraint("address_key", name=op.f("uq_news_mailbox_address_key")),
    )
    op.create_table(
        "news_announced",
        sa.Column("key", sa.String(length=200), nullable=False),
        sa.Column("announced_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("key", name=op.f("pk_news_announced")),
    )
    op.create_table(
        "news_announced_article",
        sa.Column("article_id", sa.Uuid(), nullable=False),
        sa.Column("announced_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["article_id"],
            ["news_article.id"],
            name=op.f("fk_news_announced_article_article_id_news_article"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("article_id", name=op.f("pk_news_announced_article")),
    )
    op.drop_constraint(op.f("ck_mail_log_kind"), "mail_log", type_="check")
    op.create_check_constraint(op.f("ck_mail_log_kind"), "mail_log", "kind IN ('digest', 'alert', 'test', 'news')")


def downgrade() -> None:
    op.execute("DELETE FROM mail_log WHERE kind = 'news'")
    op.drop_constraint(op.f("ck_mail_log_kind"), "mail_log", type_="check")
    op.create_check_constraint(op.f("ck_mail_log_kind"), "mail_log", "kind IN ('digest', 'alert', 'test')")
    op.drop_table("news_announced_article")
    op.drop_table("news_announced")
    op.drop_table("news_mailbox")
    op.drop_column("app_user", "news_mail")

"""mail subscriptions and finding events

The weekday digest and the P1 mails: users' subscriptions for a site or a team,
shared mailboxes per site and team (empty by default: nobody gets mail without
asking), the language of the mails (English or German, per user and per site's
or team's mailboxes), the news a matching finds (new findings, findings back
again, raised to P1 or P2), and a log of what was sent. Per feed, the version of
the normaliser that normalised all its records and a count of such full
normalisations: what one brings is a correction, not news.

Revision ID: 0015
Revises: 0014
Create Date: 2026-10-26 21:38:30.974770
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0015"
down_revision: str | None = "0014"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("source_state", sa.Column("normalizer_version", sa.Integer(), server_default="1", nullable=False))
    op.add_column("source_state", sa.Column("generation", sa.Integer(), server_default="0", nullable=False))
    op.create_table(
        "mail_log",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("site_id", sa.Uuid(), nullable=True),
        sa.Column("team_id", sa.Uuid(), nullable=True),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("period_from", sa.DateTime(timezone=True), nullable=True),
        sa.Column("period_to", sa.DateTime(timezone=True), nullable=False),
        sa.Column("recipients", postgresql.ARRAY(sa.String(length=320)), nullable=False),
        sa.Column("refused", postgresql.ARRAY(sa.String(length=320)), nullable=False),
        sa.Column("counts", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("kind IN ('digest', 'alert', 'test')", name=op.f("ck_mail_log_kind")),
        sa.CheckConstraint("status IN ('sent', 'partly', 'failed', 'empty')", name=op.f("ck_mail_log_status")),
        sa.ForeignKeyConstraint(["site_id"], ["site.id"], name=op.f("fk_mail_log_site_id_site"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["team_id"], ["team.id"], name=op.f("fk_mail_log_team_id_team"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_mail_log")),
    )
    op.create_index("ix_mail_log_scope", "mail_log", ["site_id", "team_id", "kind", "created_at"], unique=False)
    op.create_table(
        "mail_subscription",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.Column("team_id", sa.Uuid(), nullable=True),
        sa.Column("digest", sa.Boolean(), nullable=False),
        sa.Column("alerts", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_mail_subscription_site_id_site"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["team_id"], ["team.id"], name=op.f("fk_mail_subscription_team_id_team"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["app_user.id"], name=op.f("fk_mail_subscription_user_id_app_user"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_mail_subscription")),
        sa.UniqueConstraint(
            "user_id",
            "site_id",
            "team_id",
            name=op.f("uq_mail_subscription_user_id_site_id_team_id"),
            postgresql_nulls_not_distinct=True,
        ),
    )
    op.create_index(op.f("ix_mail_subscription_site_id"), "mail_subscription", ["site_id"], unique=False)
    op.create_table(
        "finding_event",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.Column("finding_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("priority", sa.String(length=2), nullable=False),
        sa.Column("previous", sa.String(length=2), nullable=True),
        sa.Column("reason", sa.String(length=200), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("alerted_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("kind IN ('new', 'reopened', 'raised')", name=op.f("ck_finding_event_kind")),
        sa.CheckConstraint("priority IN ('P1', 'P2', 'P3', 'P4')", name=op.f("ck_finding_event_priority")),
        sa.ForeignKeyConstraint(
            ["finding_id"], ["finding.id"], name=op.f("fk_finding_event_finding_id_finding"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["site_id"], ["site.id"], name=op.f("fk_finding_event_site_id_site"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_finding_event")),
    )
    op.create_index(op.f("ix_finding_event_finding_id"), "finding_event", ["finding_id"], unique=False)
    op.create_index("ix_finding_event_site_at", "finding_event", ["site_id", "at"], unique=False)
    op.add_column("app_user", sa.Column("mail_language", sa.String(length=2), server_default="en", nullable=False))
    op.create_check_constraint(op.f("ck_app_user_mail_language"), "app_user", "mail_language IN ('en', 'de')")
    op.add_column(
        "site", sa.Column("mailboxes", postgresql.ARRAY(sa.String(length=320)), server_default="{}", nullable=False)
    )
    op.add_column("site", sa.Column("mail_language", sa.String(length=2), server_default="en", nullable=False))
    op.create_check_constraint(op.f("ck_site_mail_language"), "site", "mail_language IN ('en', 'de')")
    op.add_column(
        "team", sa.Column("mailboxes", postgresql.ARRAY(sa.String(length=320)), server_default="{}", nullable=False)
    )
    op.add_column("team", sa.Column("mail_language", sa.String(length=2), server_default="en", nullable=False))
    op.create_check_constraint(op.f("ck_team_mail_language"), "team", "mail_language IN ('en', 'de')")


def downgrade() -> None:
    op.drop_column("source_state", "generation")
    op.drop_column("source_state", "normalizer_version")
    op.drop_constraint(op.f("ck_team_mail_language"), "team", type_="check")
    op.drop_column("team", "mail_language")
    op.drop_column("team", "mailboxes")
    op.drop_constraint(op.f("ck_site_mail_language"), "site", type_="check")
    op.drop_column("site", "mail_language")
    op.drop_column("site", "mailboxes")
    op.drop_constraint(op.f("ck_app_user_mail_language"), "app_user", type_="check")
    op.drop_column("app_user", "mail_language")
    op.drop_index("ix_finding_event_site_at", table_name="finding_event")
    op.drop_index(op.f("ix_finding_event_finding_id"), table_name="finding_event")
    op.drop_table("finding_event")
    op.drop_index(op.f("ix_mail_subscription_site_id"), table_name="mail_subscription")
    op.drop_table("mail_subscription")
    op.drop_index("ix_mail_log_scope", table_name="mail_log")
    op.drop_table("mail_log")

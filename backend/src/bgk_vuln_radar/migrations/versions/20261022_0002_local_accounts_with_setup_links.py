"""local accounts with setup links

Local accounts no longer need password and TOTP from the start: an admin
creates them, and the person sets both through a one-time setup link.

Revision ID: 0002
Revises: 0001
Create Date: 2026-10-22 14:16:24.312810
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_constraint(op.f("ck_app_user_credentials"), "app_user", type_="check")
    op.create_check_constraint(
        op.f("ck_app_user_credentials"),
        "app_user",
        "(auth_source = 'local' AND username IS NOT NULL)"
        " OR (auth_source = 'oidc' AND issuer IS NOT NULL AND subject IS NOT NULL)",
    )
    op.create_check_constraint(
        op.f("ck_app_user_credentials_pair"), "app_user", "(password_hash IS NULL) = (totp_secret_enc IS NULL)"
    )
    op.create_table(
        "account_setup_token",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("totp_secret_enc", sa.Text(), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["app_user.id"],
            name=op.f("fk_account_setup_token_created_by_app_user"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["app_user.id"], name=op.f("fk_account_setup_token_user_id_app_user"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_account_setup_token")),
        sa.UniqueConstraint("user_id", name=op.f("uq_account_setup_token_user_id")),
    )


def downgrade() -> None:
    op.drop_table("account_setup_token")
    op.drop_constraint(op.f("ck_app_user_credentials_pair"), "app_user", type_="check")
    op.drop_constraint(op.f("ck_app_user_credentials"), "app_user", type_="check")
    # Accounts that never finished their setup cannot satisfy the old rule.
    op.execute("DELETE FROM app_user WHERE auth_source = 'local' AND password_hash IS NULL")
    op.create_check_constraint(
        op.f("ck_app_user_credentials"),
        "app_user",
        "(auth_source = 'local' AND username IS NOT NULL AND password_hash IS NOT NULL"
        " AND totp_secret_enc IS NOT NULL)"
        " OR (auth_source = 'oidc' AND issuer IS NOT NULL AND subject IS NOT NULL)",
    )

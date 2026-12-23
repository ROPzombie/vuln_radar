"""finding flags

Three facts the Findings page counts and filters by, stored on the finding by
the matching instead of being looked up per row: the CVE is in KEV, InsightVM
detects it on the site's machines, InsightVM has a check for it. The summary
of a site with 77,000 open findings took 1.3 s with the lookups.

Revision ID: 0024
Revises: 0023
Create Date: 2026-11-08 15:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0024"
down_revision: str | None = "0023"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    for name in ("in_kev", "detected", "rapid7_checks"):
        op.add_column("finding", sa.Column(name, sa.Boolean(), nullable=False, server_default=sa.false()))
    # The facts as they are now; the next matching of each site keeps them current.
    op.execute(
        """
        UPDATE finding f SET
            in_kev = EXISTS (SELECT 1 FROM kev_entry k WHERE k.cve_id = f.vuln_id),
            detected = EXISTS (SELECT 1 FROM rapid7_detection d WHERE d.site_id = f.site_id AND d.cve_id = f.vuln_id),
            rapid7_checks = EXISTS (SELECT 1 FROM rapid7_vulnerability_cve c WHERE c.cve_id = f.vuln_id)
        """
    )


def downgrade() -> None:
    for name in ("rapid7_checks", "detected", "in_kev"):
        op.drop_column("finding", name)

"""Sites (locations or organisational units, e.g. central hosting or BGA) and who may use them.

A site is the radar's hard boundary: its software, findings and triage are
visible to its members only, and to admins, who see and manage every site.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from bgk_vuln_radar.models.base import Base, new_id, utcnow

#: Site roles, lowest to highest.
SITE_ROLES = ("viewer", "analyst", "owner")


class Site(Base):
    __tablename__ = "site"
    __table_args__ = (CheckConstraint("slug ~ '^[a-z0-9][a-z0-9-]{1,39}$'", name="slug"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    slug: Mapped[str] = mapped_column(String(40), unique=True)
    name: Mapped[str] = mapped_column(String(100))
    description: Mapped[str] = mapped_column(Text, default="")
    archived: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class SiteMember(Base):
    """A role in a site, granted by hand (``manual``) or by an IdP group (``oidc``).

    A person can hold both; the higher role applies. IdP grants are replaced at
    every login, manual grants stay until removed.
    """

    __tablename__ = "site_member"
    __table_args__ = (
        CheckConstraint("role IN ('viewer', 'analyst', 'owner')", name="role"),
        CheckConstraint("source IN ('manual', 'oidc')", name="source"),
    )

    site_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("site.id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id", ondelete="CASCADE"), primary_key=True)
    source: Mapped[str] = mapped_column(String(10), primary_key=True)
    role: Mapped[str] = mapped_column(String(10))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

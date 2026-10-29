"""Teams inside a site (Linux, Windows clients, network, ...) and who belongs to them.

A team owns part of its site's software (its scope, phase 1); its members see
only that software and the findings for it. People with a role in the whole
site, and admins, see every team of the site.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column

from bgk_vuln_radar.models.base import Base, new_id, utcnow

#: Team roles, lowest to highest. Teams are managed by the site's owners.
TEAM_ROLES = ("viewer", "analyst")


class Team(Base):
    __tablename__ = "team"
    __table_args__ = (
        UniqueConstraint("site_id", "slug"),
        CheckConstraint("slug ~ '^[a-z0-9][a-z0-9-]{1,39}$'", name="slug"),
        CheckConstraint("mail_language IN ('en', 'de')", name="mail_language"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    site_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("site.id", ondelete="CASCADE"))
    slug: Mapped[str] = mapped_column(String(40))
    name: Mapped[str] = mapped_column(String(100))
    description: Mapped[str] = mapped_column(Text, default="")
    #: Shared mailboxes for the digest and the P1 mails, entered by the site's owners; empty: none.
    mailboxes: Mapped[list[str]] = mapped_column(ARRAY(String(320)), default=list, server_default="{}")
    #: The language of the mails to the shared mailboxes: ``en`` or ``de``.
    mail_language: Mapped[str] = mapped_column(String(2), default="en", server_default="en")
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class TeamMember(Base):
    """A role in a team, granted by hand (``manual``) or by an IdP group (``oidc``).

    As with sites, a person can hold both and the higher role applies; IdP
    grants are replaced at every login.
    """

    __tablename__ = "team_member"
    __table_args__ = (
        CheckConstraint("role IN ('viewer', 'analyst')", name="role"),
        CheckConstraint("source IN ('manual', 'oidc')", name="source"),
    )

    team_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("team.id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id", ondelete="CASCADE"), primary_key=True)
    source: Mapped[str] = mapped_column(String(10), primary_key=True)
    role: Mapped[str] = mapped_column(String(10))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

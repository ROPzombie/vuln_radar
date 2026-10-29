"""Sites (locations or organisational units, e.g. central hosting or BGA) and who may use them.

A site is the radar's hard boundary: its software, findings and triage are
visible to its members only, and to admins, who see and manage every site.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, ForeignKey, String, Text, text
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from bgk_vuln_radar.models.base import Base, new_id, utcnow

#: Site roles, lowest to highest.
SITE_ROLES = ("viewer", "analyst", "owner")
#: The kinds of software Rapid7 reports that a site leaves out unless its owners say otherwise
#: (``inventory/noise.py``): Microsoft Store apps and browser add-ons.
NOISE_DEFAULTS: tuple[dict[str, str], ...] = (
    {"type": "Application Management", "family": "Intune Store App"},
    {"type": "Browser Add-On", "family": ""},
)


def _noise_defaults() -> list[dict[str, str]]:
    return [dict(kind) for kind in NOISE_DEFAULTS]


class Site(Base):
    __tablename__ = "site"
    __table_args__ = (
        CheckConstraint("slug ~ '^[a-z0-9][a-z0-9-]{1,39}$'", name="slug"),
        CheckConstraint("mail_language IN ('en', 'de')", name="mail_language"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    slug: Mapped[str] = mapped_column(String(40), unique=True)
    name: Mapped[str] = mapped_column(String(100))
    description: Mapped[str] = mapped_column(Text, default="")
    #: Shared mailboxes for the digest and the P1 mails, entered by the site's owners; empty: none.
    mailboxes: Mapped[list[str]] = mapped_column(ARRAY(String(320)), default=list, server_default="{}")
    #: The language of the mails to the shared mailboxes: ``en`` or ``de``.
    mail_language: Mapped[str] = mapped_column(String(2), default="en", server_default="en")
    #: Kinds of software Rapid7 reports that the site leaves out: ``{"type", "family"}``, an empty family
    #: for any of the type.
    noise_filter: Mapped[list[dict[str, str]]] = mapped_column(
        JSONB, default=_noise_defaults, server_default=text(f"'{json.dumps(list(NOISE_DEFAULTS))}'::jsonb")
    )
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

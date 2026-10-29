"""Identity resolution: which product a software entry is (docs/PLAN.md, section 3).

``product_name`` lists every product the vulnerability data names, under its
canonical name (``identity/normalize.py``); it is rebuilt from the affected
products after each change of the CVE list. A site's ``mapping_rule`` rows are
the decisions of its people: a canonical software name is this product (or
these products), or is to be ignored. They stay in their site, since they show
what it runs. ``identity_review`` and ``identity_gap`` are the site's review
queue, refreshed after each matching: names that name no known product, and
products whose CVEs Rapid7 finds on the site's machines while no software of
the site maps to them.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, ForeignKey, Index, String, Text, UniqueConstraint, Uuid
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column

from bgk_vuln_radar.models.base import Base, new_id, utcnow

RULE_ACTIONS = ("map", "ignore")


class ProductName(Base):
    """A product the vulnerability data names, under the lookup key its statements use."""

    __tablename__ = "product_name"
    __table_args__ = (Index("ix_product_name_vendor", "vendor"),)

    #: The canonical vendor and product.
    vendor: Mapped[str] = mapped_column(String(300), primary_key=True)
    product: Mapped[str] = mapped_column(String(300), primary_key=True)
    key_type: Mapped[str] = mapped_column(String(8), primary_key=True)
    key: Mapped[str] = mapped_column(String(400), primary_key=True)
    #: As one of the records writes them, for display.
    shown_vendor: Mapped[str] = mapped_column(Text, default="")
    shown_product: Mapped[str] = mapped_column(Text, default="")
    #: Vulnerabilities naming the product under this key.
    cves: Mapped[int] = mapped_column(default=0)


class MappingRule(Base):
    """A site's decision about a canonical software name."""

    __tablename__ = "mapping_rule"
    __table_args__ = (
        CheckConstraint(f"action IN {RULE_ACTIONS!r}", name="action"),
        UniqueConstraint("site_id", "vendor", "product", "any_version"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    site_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("site.id", ondelete="CASCADE"))
    #: The canonical name of the software it applies to.
    vendor: Mapped[str] = mapped_column(String(300))
    product: Mapped[str] = mapped_column(String(300))
    #: ``product`` is a name without its version ("java 8 update"), and the rule applies to every
    #: version in the name ("Java 8 Update 401", "... 411").
    any_version: Mapped[bool] = mapped_column(default=False)
    action: Mapped[str] = mapped_column(String(8))
    #: For ``map``: the products, as ``<key type>:<key>`` (``vp:google:chrome``).
    keys: Mapped[list[str]] = mapped_column(ARRAY(String(420)), default=list)
    #: The names as the inventory shows them, for display.
    shown_vendor: Mapped[str] = mapped_column(Text, default="")
    shown_product: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class IdentityReview(Base):
    """A software name of the site that names no known product."""

    __tablename__ = "identity_review"

    site_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("site.id", ondelete="CASCADE"), primary_key=True)
    vendor: Mapped[str] = mapped_column(String(300), primary_key=True)
    product: Mapped[str] = mapped_column(String(300), primary_key=True)
    shown_vendor: Mapped[str] = mapped_column(Text, default="")
    shown_product: Mapped[str] = mapped_column(Text, default="")
    entries: Mapped[int] = mapped_column(default=0)
    installations: Mapped[int] = mapped_column(default=0)
    #: Teams owning software with this name (team members see only their teams' names).
    teams: Mapped[list[uuid.UUID]] = mapped_column(ARRAY(Uuid), default=list)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)


class IdentityGap(Base):
    """A product whose CVEs Rapid7 finds on the site's machines, with no software of the site mapped to it."""

    __tablename__ = "identity_gap"

    site_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("site.id", ondelete="CASCADE"), primary_key=True)
    #: The product's canonical name (vendor empty where the records name none).
    vendor: Mapped[str] = mapped_column(String(300), primary_key=True)
    product: Mapped[str] = mapped_column(String(300), primary_key=True)
    shown_vendor: Mapped[str] = mapped_column(Text, default="")
    shown_product: Mapped[str] = mapped_column(Text, default="")
    #: Its lookup keys, as ``<key type>:<key>``: what a rule maps to.
    keys: Mapped[list[str]] = mapped_column(ARRAY(String(420)), default=list)
    #: CVEs of the product that Rapid7 finds and the radar has no finding for.
    cves: Mapped[int] = mapped_column(default=0)
    #: The most machines any of them was found on.
    machines: Mapped[int] = mapped_column(default=0)
    examples: Mapped[list[str]] = mapped_column(ARRAY(String(32)), default=list)
    #: Teams on whose machines Rapid7 finds them.
    teams: Mapped[list[uuid.UUID]] = mapped_column(ARRAY(Uuid), default=list)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)

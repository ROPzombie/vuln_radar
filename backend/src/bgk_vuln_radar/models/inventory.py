"""The software stack of each site, and where it comes from.

The radar keeps software, never machines. The Rapid7 import reads which
machines carry which software, aggregates per site and drops the machines:
``installations`` counts them, and no table names one.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, Identity, Index, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column

from bgk_vuln_radar.models.base import Base, new_id, utcnow

#: Exposures an asset group can stand for, most exposed first.
EXPOSURES = ("internet-facing", "dmz", "internal")
#: A software entry's exposure: that of its most exposed machine, or unknown.
SOFTWARE_EXPOSURES = (*EXPOSURES, "unknown")
#: ``file``: a list imported from a file (e.g. "OT appliances"); ``manual``: the software added by hand.
SOURCE_KINDS = ("rapid7", "file", "manual")
RAPID7_RUN_STATUSES = ("running", "done", "failed")
#: ``held``: the selection suddenly matched no or far fewer machines; the stack was kept.
IMPORT_STATUSES = ("done", "held", "failed")


class Rapid7Run(Base):
    """One run of the Rapid7 import (download and aggregation) for all sites at once."""

    __tablename__ = "rapid7_run"
    __table_args__ = (CheckConstraint(f"status IN {RAPID7_RUN_STATUSES!r}", name="status"),)

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    started_at: Mapped[datetime] = mapped_column(default=utcnow)
    finished_at: Mapped[datetime | None]
    status: Mapped[str] = mapped_column(String(16), default="running")
    #: ``schedule``, or the name of the admin who asked for the run.
    trigger: Mapped[str] = mapped_column(String(200))
    software_export_id: Mapped[str | None] = mapped_column(String(200))
    asset_export_id: Mapped[str | None] = mapped_column(String(200))
    machines: Mapped[int | None]
    installations: Mapped[int | None]
    message: Mapped[str | None] = mapped_column(Text)


class Rapid7GroupSet(Base):
    """How many machines of the last export share one combination of asset groups.

    Enough to preview a site's selection, to count machines per group and to
    find overlaps between sites, without keeping a single machine.
    """

    __tablename__ = "rapid7_group_set"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    groups: Mapped[list[str]] = mapped_column(ARRAY(String(200)))
    machines: Mapped[int]
    machines_with_software: Mapped[int]


class ExposureGroup(Base):
    """A Rapid7 asset group that stands for an exposure (set by admins)."""

    __tablename__ = "exposure_group"
    __table_args__ = (CheckConstraint(f"exposure IN {EXPOSURES!r}", name="exposure"),)

    group_name: Mapped[str] = mapped_column(String(200), primary_key=True)
    exposure: Mapped[str] = mapped_column(String(20))


class SiteRapid7Group(Base):
    """An asset group whose machines belong to a site (set by admins)."""

    __tablename__ = "site_rapid7_group"

    site_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("site.id", ondelete="CASCADE"), primary_key=True)
    group_name: Mapped[str] = mapped_column(String(200), primary_key=True)


class TeamRapid7Group(Base):
    """An asset group whose machines' software a team owns (set by site owners)."""

    __tablename__ = "team_rapid7_group"

    team_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("team.id", ondelete="CASCADE"), primary_key=True)
    group_name: Mapped[str] = mapped_column(String(200), primary_key=True)


class InventorySource(Base):
    """Where part of a site's software comes from; each is replaced only by a newer run of itself."""

    __tablename__ = "inventory_source"
    __table_args__ = (
        CheckConstraint(f"kind IN {SOURCE_KINDS!r}", name="kind"),
        UniqueConstraint("site_id", "kind", "name"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    site_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("site.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(10))
    name: Mapped[str] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    #: The team that owns a list's software (none: no team, the site's owners see it as unassigned).
    team_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("team.id", ondelete="SET NULL"))


class InventoryImport(Base):
    """One import into one source, with what changed."""

    __tablename__ = "inventory_import"
    __table_args__ = (
        CheckConstraint(f"status IN {IMPORT_STATUSES!r}", name="status"),
        Index("ix_inventory_import_source_started", "source_id", "started_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("inventory_source.id", ondelete="CASCADE"))
    rapid7_run_id: Mapped[int | None] = mapped_column(ForeignKey("rapid7_run.id", ondelete="SET NULL"), index=True)
    started_at: Mapped[datetime] = mapped_column(default=utcnow)
    finished_at: Mapped[datetime | None]
    status: Mapped[str] = mapped_column(String(10))
    #: The source's first import: what it finds is the baseline and raises no alerts.
    is_baseline: Mapped[bool] = mapped_column(default=False)
    machines: Mapped[int] = mapped_column(default=0)
    machines_with_software: Mapped[int] = mapped_column(default=0)
    entries: Mapped[int] = mapped_column(default=0)
    added: Mapped[int] = mapped_column(default=0)
    removed: Mapped[int] = mapped_column(default=0)
    #: Entries seen with another version of the same product: kept, with their findings (migration 0025).
    replaced: Mapped[int] = mapped_column(default=0, server_default="0")
    #: Entries not seen this time but kept (removed after three runs in a row).
    missing: Mapped[int] = mapped_column(default=0)
    #: Machines per asset group (``groups``) and per team id (``teams``) within the site.
    coverage: Mapped[dict[str, Any]] = mapped_column(default=dict)
    message: Mapped[str | None] = mapped_column(Text)
    #: Who imported a list (none for Rapid7's imports).
    imported_by: Mapped[str | None] = mapped_column(String(200))


class Software(Base):
    """One entry of a site's software stack: a version of a product on a platform, with its exposure.

    ``installations`` counts the machines; which machines they are is not kept.
    """

    __tablename__ = "software"
    __table_args__ = (
        CheckConstraint(f"exposure IN {SOFTWARE_EXPOSURES!r}", name="exposure"),
        UniqueConstraint("source_id", "key"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    site_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("site.id", ondelete="CASCADE"), index=True)
    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("inventory_source.id", ondelete="CASCADE"))
    #: SHA-256 of what makes the entry: vendor, product, version, platform, exposure and OS flag.
    key: Mapped[str] = mapped_column(String(64))
    vendor: Mapped[str] = mapped_column(String(300))
    product: Mapped[str] = mapped_column(String(300))
    version: Mapped[str] = mapped_column(String(200))
    #: Rapid7's classification, e.g. family "Intune Store App", type "Application Management".
    family: Mapped[str] = mapped_column(String(200), default="")
    type: Mapped[str] = mapped_column(String(100), default="")
    #: The OS it runs on, e.g. "Ubuntu Linux 24.04" or "Microsoft Windows Server 2022".
    platform: Mapped[str] = mapped_column(String(200), default="")
    os_family: Mapped[str] = mapped_column(String(50), default="")
    #: Rapid7's osType of its machines (e.g. Server, Workstation), or "mixed".
    os_type: Mapped[str] = mapped_column(String(50), default="")
    exposure: Mapped[str] = mapped_column(String(20), default="unknown")
    #: The operating system itself, which Rapid7 records on the machine, not as software.
    is_os: Mapped[bool] = mapped_column(default=False)
    installations: Mapped[int] = mapped_column(default=0)
    #: Rapid7's detection certainty (best of all installations); below 0.8 matches count as probable.
    certainty: Mapped[float] = mapped_column(default=1.0)
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)
    #: Imports in a row that did not see the entry; it is removed at three.
    missing_runs: Mapped[int] = mapped_column(default=0)
    #: Of Rapid7's entries: the version the import last replaced (the same product on the same platform and
    #: exposure, updated), and when. The findings stay with the entry; the matching after it resolves those
    #: the new version is not affected by with "updated to ..." (migration 0025).
    replaced_version: Mapped[str | None] = mapped_column(String(200))
    replaced_at: Mapped[datetime | None]
    #: Of software added by hand: a note, and the day to confirm that it is still in use.
    notes: Mapped[str | None] = mapped_column(Text)
    review_by: Mapped[date | None]
    #: Who added or last changed it by hand or with a list, and when: the matching after that lists its new
    #: findings without news (whoever added it knows it is there). Of Rapid7's entries: when the import moved
    #: it to another exposure after admins chose the asset groups' exposures anew, or the site's owners
    #: switched its kind in the noise filter.
    changed_by: Mapped[str | None] = mapped_column(String(200))
    changed_at: Mapped[datetime | None]


class SoftwareTeam(Base):
    """A team owns a software entry: so many of its installations are on the team's machines."""

    __tablename__ = "software_team"

    software_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("software.id", ondelete="CASCADE"), primary_key=True)
    team_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("team.id", ondelete="CASCADE"), primary_key=True, index=True)
    installations: Mapped[int]

"""Rapid7's view of a vulnerability: InsightVM's checks, Metasploit's modules, Rapid7's posts, and
InsightVM's detections on each site's machines.

The InsightVM vulnerability content, the Metasploit module metadata and
Rapid7's blog posts on emergent threats are global vulnerability data: which
CVEs InsightVM can detect, since when, the public exploits, and Rapid7's
write-ups.
Detections are site data, aggregated during the Rapid7 import like the
software: per site and team, the CVE, the Rapid7 vulnerability IDs, the number
of machines and the first-found time. No table holds a machine (docs/PLAN.md,
section 5).
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import CheckConstraint, Float, ForeignKey, ForeignKeyConstraint, Index, String, Text
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from bgk_vuln_radar.models.base import Base


class Rapid7Vulnerability(Base):
    """A vulnerability definition of InsightVM: what its checks detect, e.g. ``msft-cve-2025-59230``."""

    __tablename__ = "rapid7_vulnerability"

    id: Mapped[str] = mapped_column(String(200), primary_key=True)
    title: Mapped[str] = mapped_column(Text, default="")
    #: Rapid7's rating: Critical, Severe or Moderate.
    severity: Mapped[str] = mapped_column(String(16), default="")
    cvss_v3_score: Mapped[float | None] = mapped_column(Float)
    #: When Rapid7 added the definition: from then on InsightVM can detect it.
    added: Mapped[date | None]
    modified: Mapped[date | None]
    published: Mapped[date | None]
    #: Rapid7's categories, e.g. "Microsoft Windows", "CISA KEV", "Exploited in the Wild".
    categories: Mapped[list[str]] = mapped_column(ARRAY(String(200)), default=list)
    #: Public exploits Rapid7 knows: ``{"source": "metasploit" | "exploitdb", "id", "name", "rank", "skill_level"}``.
    exploits: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list)


class Rapid7VulnerabilityCve(Base):
    """A CVE that an InsightVM vulnerability definition names."""

    __tablename__ = "rapid7_vulnerability_cve"
    __table_args__ = (Index("ix_rapid7_vulnerability_cve_rapid7_id", "rapid7_id"),)

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    rapid7_id: Mapped[str] = mapped_column(ForeignKey("rapid7_vulnerability.id", ondelete="CASCADE"), primary_key=True)


class MetasploitModule(Base):
    """A Metasploit module that names CVEs (from ``modules_metadata_base.json``)."""

    __tablename__ = "metasploit_module"

    #: ``exploit/windows/smb/ms17_010_eternalblue``.
    fullname: Mapped[str] = mapped_column(String(300), primary_key=True)
    name: Mapped[str] = mapped_column(Text, default="")
    #: ``exploit``, ``auxiliary`` or ``post``.
    type: Mapped[str] = mapped_column(String(20))
    #: Metasploit's reliability rank: 600 excellent, 500 great, 400 good, 300 normal, 200 average,
    #: 100 low, 0 manual.
    rank: Mapped[int] = mapped_column(default=0)
    #: The module can check whether a target is vulnerable without exploiting it.
    check: Mapped[bool] = mapped_column(default=False)
    disclosed: Mapped[date | None]
    modified: Mapped[datetime | None]
    #: Its file in the repository, ``/modules/exploits/windows/smb/ms17_010_eternalblue.rb``.
    path: Mapped[str] = mapped_column(Text, default="")


class MetasploitModuleCve(Base):
    """A CVE that a Metasploit module names."""

    __tablename__ = "metasploit_module_cve"
    __table_args__ = (Index("ix_metasploit_module_cve_module", "module"),)

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    module: Mapped[str] = mapped_column(ForeignKey("metasploit_module.fullname", ondelete="CASCADE"), primary_key=True)


#: Kinds of Rapid7 posts the radar keeps: Emergent Threat Response, and Rapid7's own disclosures.
POST_KINDS = ("etr", "disclosure")


class Rapid7Post(Base):
    """A post of Rapid7's blog on an emergent threat or a vulnerability Rapid7 disclosed; not its text."""

    __tablename__ = "rapid7_post"
    __table_args__ = (CheckConstraint(f"kind IN {POST_KINDS!r}", name="kind"),)

    guid: Mapped[str] = mapped_column(String(200), primary_key=True)
    title: Mapped[str] = mapped_column(Text, default="")
    link: Mapped[str] = mapped_column(Text, default="")
    published: Mapped[datetime | None]
    kind: Mapped[str] = mapped_column(String(16))
    categories: Mapped[list[str]] = mapped_column(ARRAY(String(200)), default=list)


class Rapid7PostCve(Base):
    """A CVE that a Rapid7 post names."""

    __tablename__ = "rapid7_post_cve"
    __table_args__ = (Index("ix_rapid7_post_cve_guid", "guid"),)

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    guid: Mapped[str] = mapped_column(ForeignKey("rapid7_post.guid", ondelete="CASCADE"), primary_key=True)


class Rapid7Detection(Base):
    """A CVE that InsightVM found on machines of a site, as of the site's last Rapid7 import."""

    __tablename__ = "rapid7_detection"
    __table_args__ = (Index("ix_rapid7_detection_cve_id", "cve_id"),)

    site_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("site.id", ondelete="CASCADE"), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    #: The Rapid7 vulnerability definitions that found it on the site's machines.
    rapid7_ids: Mapped[list[str]] = mapped_column(ARRAY(String(200)))
    machines: Mapped[int]
    first_found: Mapped[datetime | None]
    imported_at: Mapped[datetime]


class Rapid7DetectionTeam(Base):
    """The machines of one team of the site among those of a detection."""

    __tablename__ = "rapid7_detection_team"
    __table_args__ = (
        ForeignKeyConstraint(
            ["site_id", "cve_id"],
            ["rapid7_detection.site_id", "rapid7_detection.cve_id"],
            name="fk_rapid7_detection_team_detection",
            ondelete="CASCADE",
        ),
    )

    site_id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    team_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("team.id", ondelete="CASCADE"), primary_key=True)
    #: The Rapid7 vulnerability definitions that found it on the team's machines.
    rapid7_ids: Mapped[list[str]] = mapped_column(ARRAY(String(200)))
    machines: Mapped[int]
    first_found: Mapped[datetime | None]

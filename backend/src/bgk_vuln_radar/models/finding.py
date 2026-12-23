"""Findings: a vulnerability that affects a software entry of a site.

A finding belongs to its site: the same CVE in two sites is two findings, with
their own triage. Team members see the findings of the software their teams
own. The matcher (``matching/engine.py``) creates and updates them; it never
deletes one, so triage history survives: a finding that no longer applies is
``resolved`` with the reason.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, Identity, Index, String, Text, UniqueConstraint, false
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from bgk_vuln_radar.models.base import Base, new_id, utcnow

#: ``affected``: the version is in an affected range; ``unknown``: the product
#: matches, but whether its version is affected cannot be told.
VERDICTS = ("affected", "unknown")
#: ``confirmed``: an exact key (distro package, CPE, package URL, vendor and
#: product) and an affected version; ``probable``: an exact key, version
#: unknown; ``possible``: a name that is only similar (later).
CONFIDENCES = ("confirmed", "probable", "possible")
PRIORITIES = ("P1", "P2", "P3", "P4")
#: The triage workflow (``triage.py``); ``resolved`` is set by the matcher when the finding no longer applies.
FINDING_STATUSES = ("new", "acknowledged", "in_progress", "mitigated", "not_affected", "risk_accepted", "resolved")
#: Still to be dealt with: the findings list's "open".
OPEN_STATUSES = ("new", "acknowledged", "in_progress")
#: Settled by triage: mitigated, not affected, or its risk accepted (until the review date).
SETTLED_STATUSES = ("mitigated", "not_affected", "risk_accepted")


class Finding(Base):
    __tablename__ = "finding"
    __table_args__ = (
        CheckConstraint(f"verdict IN {VERDICTS!r}", name="verdict"),
        CheckConstraint(f"confidence IN {CONFIDENCES!r}", name="confidence"),
        CheckConstraint(f"priority IN {PRIORITIES!r}", name="priority"),
        CheckConstraint(f"status IN {FINDING_STATUSES!r}", name="status"),
        UniqueConstraint("site_id", "software_id", "vuln_id"),
        Index("ix_finding_site_status_priority", "site_id", "status", "priority"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=new_id)
    site_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("site.id", ondelete="CASCADE"))
    #: None once the software entry is gone (its finding is resolved then).
    software_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("software.id", ondelete="SET NULL"), index=True)
    vuln_id: Mapped[str] = mapped_column(ForeignKey("vulnerability.id", ondelete="CASCADE"), index=True)
    #: The software as it was matched, kept when the entry is gone.
    vendor: Mapped[str] = mapped_column(String(300), default="")
    product: Mapped[str] = mapped_column(String(300), default="")
    version: Mapped[str] = mapped_column(String(200), default="")
    platform: Mapped[str] = mapped_column(String(200), default="")
    verdict: Mapped[str] = mapped_column(String(16))
    confidence: Mapped[str] = mapped_column(String(16))
    priority: Mapped[str] = mapped_column(String(2))
    #: The rule that set the priority, e.g. "in CISA KEV".
    priority_reason: Mapped[str] = mapped_column(String(200), default="")
    #: Why it matched: the feed statements that decided, with the versions compared.
    evidence: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list)
    status: Mapped[str] = mapped_column(String(16), default="new")
    #: Why it has its status: the matcher's reason it was resolved ("no longer affected", "software removed",
    #: "vulnerability rejected"), or the reason given in triage.
    status_reason: Mapped[str | None] = mapped_column(Text)
    #: Who gave it its status in triage, and when; none for the matcher's own.
    triaged_by: Mapped[str | None] = mapped_column(String(200))
    triaged_at: Mapped[datetime | None]
    #: The last day of an accepted risk (at most six months ahead); the day after, the finding is open again.
    review_by: Mapped[date | None]
    #: Found by the first matching of the site's software: listed, never alerted.
    is_baseline: Mapped[bool] = mapped_column(default=False)
    #: Facts the pages count and filter by, written by the matching so the counts need no lookups per row
    #: (migration 0024): the CVE is in KEV; InsightVM detects it on the site's machines; InsightVM has a
    #: check for it at all.
    in_kev: Mapped[bool] = mapped_column(default=False, server_default=false())
    detected: Mapped[bool] = mapped_column(default=False, server_default=false())
    rapid7_checks: Mapped[bool] = mapped_column(default=False, server_default=false())
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    #: When the matcher last found it applies.
    last_matched: Mapped[datetime] = mapped_column(default=utcnow)
    resolved_at: Mapped[datetime | None]


#: ``new``: a finding that is news (not baseline); ``reopened``: one that applies again;
#: ``raised``: one that moved up to P1 or P2 by news about its vulnerability; ``review``: one
#: whose risk acceptance ran out (``triage.py``); ``fix``: a fix is named now for one without;
#: ``detected``: InsightVM detects it now (the radar's news, not the mails').
EVENT_KINDS = ("new", "reopened", "raised", "review", "fix", "detected")
#: What the mails report; ``detected`` repeats a finding the radar named before.
MAIL_KINDS = ("new", "reopened", "raised", "review", "fix")


class FindingEvent(Base):
    """News from a matching about a finding: the digest and the P1 mails are made of these.

    Baseline findings, a feed's first load and new ways of identifying software
    bring none (``matching/engine.py``): they bring years of records, not news.
    """

    __tablename__ = "finding_event"
    __table_args__ = (
        CheckConstraint(f"kind IN {EVENT_KINDS!r}", name="kind"),
        CheckConstraint(f"priority IN {PRIORITIES!r}", name="priority"),
        Index("ix_finding_event_site_at", "site_id", "at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    site_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("site.id", ondelete="CASCADE"))
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("finding.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(16))
    #: The finding's priority after the change, and before it for a raise.
    priority: Mapped[str] = mapped_column(String(2))
    previous: Mapped[str | None] = mapped_column(String(2))
    reason: Mapped[str] = mapped_column(String(200), default="")
    at: Mapped[datetime] = mapped_column(default=utcnow)
    #: When the P1 mail about it was sent (or given up: no recipients, too old).
    alerted_at: Mapped[datetime | None]
    #: When the P1 card about it was posted to Teams (or given up: too old); ``notify/teams.py``.
    posted_at: Mapped[datetime | None]


class SiteMatch(Base):
    """The last matching of a site's software; a site without a row has never been matched."""

    __tablename__ = "site_match"

    site_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("site.id", ondelete="CASCADE"), primary_key=True)
    matched_at: Mapped[datetime] = mapped_column(default=utcnow)
    software: Mapped[int] = mapped_column(default=0)
    #: Open findings after the run, and what the run changed.
    findings: Mapped[int] = mapped_column(default=0)
    new: Mapped[int] = mapped_column(default=0)
    resolved: Mapped[int] = mapped_column(default=0)
    took_ms: Mapped[int] = mapped_column(default=0)
    #: Feeds with normalised data at this matching. A later finding that only feeds new since
    #: then decided (a feed's first load) is baseline too: as old as the feed's records, not news.
    feeds: Mapped[list[str]] = mapped_column(ARRAY(String(40)), default=list)
    #: The version of identity resolution at this matching (``identity/resolve.py``).
    identity: Mapped[int] = mapped_column(default=0, server_default="0")

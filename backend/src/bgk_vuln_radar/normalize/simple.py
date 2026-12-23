"""Feeds whose records map onto one row each: CISA KEV, FIRST EPSS, Rapid7's vulnerability content,
Metasploit's modules, Exploit-DB's entries and Rapid7's blog posts."""

from __future__ import annotations

import re
import uuid
from collections import defaultdict
from datetime import date, datetime
from typing import Any
from urllib.parse import urlsplit

from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.normalize.cve5 import CVE_ID
from bgk_vuln_radar.normalize.keys import vp_key
from bgk_vuln_radar.sources.bsi_wid import FEED as WID_FEED
from bgk_vuln_radar.sources.exploitdb import TYPES as EXPLOITDB_TYPES
from bgk_vuln_radar.sources.msrc import FEED as MSRC_FEED
from bgk_vuln_radar.sources.news import FEEDS_BY_NAME

#: CVE IDs anywhere in a text, whatever separates them.
_CVE_IN_TEXT = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
#: Exploit sources of the InsightVM content: public exploits (docs/PLAN.md, section 6).
EXPLOIT_SOURCES = ("metasploit", "exploitdb")
#: Metasploit module types the radar keeps; payloads, encoders and the like name no CVE.
MODULE_TYPES = ("exploit", "auxiliary", "post")


class RecordError(ValueError):
    """The record cannot be used."""


def _date(value: object) -> date | None:
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value.strip()[:10])
    except ValueError:
        return None


def _str(value: object, limit: int = 4000) -> str:
    return value.strip()[:limit] if isinstance(value, str) else ""


def kev_row(source_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    """A ``kev_entry`` row from one entry of the KEV catalog."""
    if not CVE_ID.match(source_id):
        raise RecordError(f"invalid CVE ID {source_id!r}")
    return {
        "cve_id": source_id,
        "vendor": _str(payload.get("vendorProject"), 500),
        "product": _str(payload.get("product"), 500),
        "name": _str(payload.get("vulnerabilityName"), 1000),
        "date_added": _date(payload.get("dateAdded")),
        "due_date": _date(payload.get("dueDate")),
        "known_ransomware": _str(payload.get("knownRansomwareCampaignUse")).lower() == "known",
        "required_action": _str(payload.get("requiredAction")),
        "notes": _str(payload.get("notes")),
    }


def epss_row(source_id: str, payload: dict[str, Any], modified_at: datetime | None) -> dict[str, Any]:
    """An ``epss_score`` row; the record's modification time is the date of its EPSS file."""
    if not CVE_ID.match(source_id):
        raise RecordError(f"invalid CVE ID {source_id!r}")
    score, percentile = payload.get("epss"), payload.get("percentile")
    for value in (score, percentile):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 1:
            raise RecordError(f"EPSS value {value!r} out of range")
    return {
        "cve_id": source_id,
        "score": float(score),  # type: ignore[arg-type]  # checked above
        "percentile": float(percentile),  # type: ignore[arg-type]
        "scored_on": modified_at.date() if modified_at else None,
    }


def rapid7_row(source_id: str, payload: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """A ``rapid7_vulnerability`` row from one InsightVM vulnerability definition, and the CVEs it names."""
    if not source_id or len(source_id) > 200 or _str(payload.get("id"), 200) != source_id:
        raise RecordError(f"invalid Rapid7 vulnerability ID {source_id!r}")
    # Rapid7 lists CVEs and categories as comma-separated text; CVE lists are read whole, whatever
    # separates them (Oracle's patch updates name hundreds).
    cves = {cve.upper() for cve in _CVE_IN_TEXT.findall(str(payload.get("cves") or ""))}
    categories = {part.strip()[:200] for part in _str(payload.get("categories")).split(",")}
    exploits: dict[tuple[str, str], dict[str, str]] = {}
    for item in payload.get("exploits") or []:
        if isinstance(item, dict) and (source := _str(item.get("source"), 40).lower()) in EXPLOIT_SOURCES:
            exploit = {
                "source": source,
                "id": _str(item.get("id"), 300),
                "name": _str(item.get("name"), 500),
                "rank": _str(item.get("rank"), 40),
                "skill_level": _str(item.get("skill_level"), 40),
            }
            exploits.setdefault((source, exploit["id"]), exploit)
    score = payload.get("cvss_v3_score")
    scored = isinstance(score, (int, float)) and not isinstance(score, bool) and _str(payload.get("cvss_v3_vector"))
    row = {
        "id": source_id,
        "title": _str(payload.get("title"), 1000),
        "severity": _str(payload.get("severity"), 16),
        # Without a vector, the score is Rapid7's 0.0 placeholder.
        "cvss_v3_score": float(score) if scored else None,  # type: ignore[arg-type]  # checked above
        "added": _date(payload.get("added")),
        "modified": _date(payload.get("modified")),
        "published": _date(payload.get("published")),
        "categories": sorted(category for category in categories if category),
        "exploits": list(exploits.values()),
    }
    return row, sorted(cves)


#: More CVEs than a check names (Oracle's patch updates name hundreds): a list like those below.
MAX_CHECK_CVES = 2000


def rapid7_check(source_id: str, cves: list[str]) -> bool:
    """Whether an InsightVM definition is a check. Its lists of the CVEs a platform is not affected by
    (``linuxrpm-rhsa-rhel9-family-unaffected-vulns``: 12,434 CVEs on 2026-10-27) are none: they check none of
    them, and they carry the exploits of all of them (Apache's, sudo's, MariaDB's for each)."""
    return not source_id.endswith("-unaffected-vulns") and len(cves) <= MAX_CHECK_CVES


def _cves(values: object) -> list[str]:
    found = {value.strip().upper() for value in values if isinstance(value, str)} if isinstance(values, list) else set()
    return sorted(cve for cve in found if CVE_ID.match(cve))


def _datetime(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    return parsed if parsed.tzinfo else None


def metasploit_row(source_id: str, payload: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """A ``metasploit_module`` row from one module of the metadata, and the CVEs it names."""
    module_type = _str(payload.get("type"), 20)
    if _str(payload.get("fullname"), 300) != source_id or module_type not in MODULE_TYPES:
        raise RecordError(f"invalid Metasploit module {source_id!r}")
    cves = _cves(payload.get("cves"))
    if not cves:
        raise RecordError(f"Metasploit module {source_id!r} names no CVE")
    rank = payload.get("rank")
    row = {
        "fullname": source_id,
        "name": _str(payload.get("name"), 1000),
        "type": module_type,
        "rank": rank if isinstance(rank, int) and not isinstance(rank, bool) and 0 <= rank <= 600 else 0,
        "check": payload.get("check") is True,
        "disclosed": _date(payload.get("disclosure_date")),
        "modified": _module_time(payload.get("mod_time")),
        "path": _str(payload.get("path"), 500) if _str(payload.get("path")).startswith("/modules/") else "",
    }
    return row, cves


#: An entry's file in Exploit-DB's repository: the link the radar builds stays there.
_EXPLOIT_FILE = re.compile(r"^exploits/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_.-]+)+$")


def exploitdb_row(source_id: str, payload: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """An ``exploitdb_entry`` row from one entry of Exploit-DB's list, and the CVEs it names."""
    if not source_id.isdigit() or len(source_id) > 9:
        raise RecordError(f"invalid Exploit-DB number {source_id!r}")
    exploit_type = _str(payload.get("type"), 16).lower()
    if exploit_type not in EXPLOITDB_TYPES:
        raise RecordError(f"Exploit-DB entry {source_id} of type {exploit_type!r}")
    cves = _cves(payload.get("cves"))
    if not cves:
        raise RecordError(f"Exploit-DB entry {source_id} names no CVE")
    path = _str(payload.get("file"), 300)
    row = {
        "id": int(source_id),
        "title": _str(payload.get("description"), 1000),
        "type": exploit_type,
        "platform": _str(payload.get("platform"), 32).lower(),
        "published": _date(payload.get("date_published")),
        "verified": _str(payload.get("verified")) == "1",
        "path": path if _EXPLOIT_FILE.match(path) and ".." not in path else "",
    }
    return row, cves


#: ``EUVD-2026-107265``.
EUVD_ID = re.compile(r"^EUVD-\d{4}-\d{1,9}$")
#: A template's file in ProjectDiscovery's repository: the link the radar builds stays there.
_TEMPLATE = re.compile(r"^[A-Za-z0-9_-]+(?:/[A-Za-z0-9_.-]+)*\.yaml$")


def nuclei_row(source_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    """A ``nuclei_template`` row from one template of ProjectDiscovery's list."""
    if not CVE_ID.match(source_id):
        raise RecordError(f"invalid CVE ID {source_id!r}")
    path = _str(payload.get("path"), 300)
    return {
        "cve_id": source_id,
        "name": _str(payload.get("name"), 500),
        "severity": _str(payload.get("severity"), 16).lower(),
        "path": path if _TEMPLATE.match(path) and ".." not in path else "",
    }


def euvd_rows(source_id: str, payload: dict[str, Any]) -> list[dict[str, Any]]:
    """``euvd_entry`` rows from one EUVD record: one per CVE it names."""
    if not EUVD_ID.match(source_id):
        raise RecordError(f"invalid EUVD ID {source_id!r}")
    cves = _cves(payload.get("cves"))
    if not cves:
        raise RecordError(f"EUVD record {source_id!r} names no CVE")
    exploited = _date(payload.get("exploited_since"))
    return [{"cve_id": cve, "euvd_id": source_id, "exploited_since": exploited} for cve in cves]


def _module_time(value: object) -> datetime | None:
    """``2025-06-06 12:39:33 +0000``."""
    if not isinstance(value, str):
        return None
    try:
        return datetime.strptime(value.strip(), "%Y-%m-%d %H:%M:%S %z")
    except ValueError:
        return None


def rapid7_post_row(source_id: str, payload: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """A ``rapid7_post`` row from one post of Rapid7's blog, and the CVEs it names.

    Links are kept only to Rapid7's own site over HTTPS: the UI shows them as links.
    """
    kind = _str(payload.get("kind"), 16)
    if not source_id or _str(payload.get("guid"), 200) != source_id or kind not in ("etr", "disclosure"):
        raise RecordError(f"invalid Rapid7 post {source_id!r}")
    link = _str(payload.get("link"), 2000)
    parts = urlsplit(link)
    host = (parts.hostname or "").lower()
    trusted = parts.scheme == "https" and (host == "rapid7.com" or host.endswith(".rapid7.com"))
    categories = payload.get("categories")
    row = {
        "guid": source_id,
        "title": _str(payload.get("title"), 1000),
        "link": link if trusted else "",
        "published": _datetime(payload.get("published")),
        "kind": kind,
        "categories": [_str(c, 200) for c in categories if _str(c, 200)] if isinstance(categories, list) else [],
    }
    return row, _cves(payload.get("cves"))


def news_article_row(source_id: str, payload: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """A ``news_article`` row from one article of a news feed (``sources/news.py``), and the CVEs it names.

    The row's id is derived from the record's id, so a changed article replaces its row. Links are kept
    only over HTTPS to one of the feed's hosts: the board shows them as links.
    """
    feed = FEEDS_BY_NAME.get(_str(payload.get("feed"), 40))
    guid = _str(payload.get("guid"), 500)
    if feed is None or not guid or source_id != f"{feed.name}:{guid}":
        raise RecordError(f"invalid news article {source_id!r}")
    link = _str(payload.get("link"), 2000)
    try:
        parts = urlsplit(link)
        trusted = parts.scheme == "https" and (parts.hostname or "").lower() in feed.hosts
    except ValueError:  # not an address
        trusted = False
    row = {
        "id": uuid.uuid5(uuid.NAMESPACE_URL, f"bgk-vuln-radar:news:{source_id}"),
        "feed": feed.name,
        "guid": guid,
        "title": _str(payload.get("title"), 1000),
        "link": link if trusted else "",
        "published": _datetime(payload.get("published")),
        "fetched_at": utcnow(),
        "language": feed.language,
        "kind": feed.kind,
        "text_fetched": bool(payload.get("text_fetched")),
    }
    return row, _cves(payload.get("cves"))


#: BSI's version ranges: "<5.36.00.16", "<=2.4", "Appliance <5.32.00.18" (a part of the product, then the bound).
_WID_RANGE = re.compile(r"^(?P<part>.*?)\s*(?P<operator><=|<)\s*(?P<version>\S.*)$")
#: BSI's vendor of open-source projects, which is none.
_WID_NO_VENDOR = frozenset({"open source"})


def wid_rows(source_id: str, payload: dict[str, Any]) -> list[dict[str, Any]]:
    """The ``vuln_affected`` rows of one BSI WID advisory (``sources/bsi_wid.py``): per CVE and product, the
    versions that fix it. A range "<X" says that X fixes it, "<=X" that X is the last one affected."""
    grouped: dict[tuple[str, str, str], list[dict[str, str]]] = defaultdict(list)  # (CVE, vendor, product)
    for item in payload.get("products") or []:
        match = _WID_RANGE.match(str(item.get("range") or "").strip())
        if match is None:
            continue
        vendor = str(item.get("vendor") or "").strip()
        product = " ".join(part for part in (str(item.get("product") or "").strip(), match["part"].strip()) if part)
        if vendor and product.lower().startswith(vendor.lower() + " "):
            product = product[len(vendor) + 1 :]  # "Dell Avamar" of Dell
        bound = "fixed" if match["operator"] == "<" else "last_affected"
        interval = {"status": "affected", "scheme": "generic", bound: match["version"].strip()[:100]}
        for cve in item.get("cves") or []:
            ranges = grouped[(str(cve), vendor, product)]
            if CVE_ID.match(str(cve)) and interval not in ranges:
                ranges.append(interval)
    rows = []
    for (cve, vendor, product), ranges in grouped.items():
        named = None if vendor.lower() in _WID_NO_VENDOR else vendor or None
        key = vp_key(named, product)
        if key is None or not ranges:
            continue
        rows.append(
            {
                "vuln_id": cve,
                "feed": WID_FEED,
                "origin": "bsi",
                "key_type": "vp",
                "key": key[:400],
                "vendor": named,
                "product": product[:1000],
                "package_name": None,
                "collection_url": None,
                "platforms": [],
                "default_status": None,
                "ranges": ranges,
                "quality": "range",
                "note": None,
                "advisory": source_id[:200],
                "severity": str(payload.get("severity") or "")[:16] or None,
            }
        )
    return rows


def msrc_status_row(source_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
    """The ``msrc_status`` row of one CVE in Microsoft's Security Update Guide; None where it states none."""
    if not CVE_ID.match(source_id):
        raise ValueError(f"not a CVE: {source_id!r}")
    status = payload.get("status")
    if not isinstance(status, dict) or "exploited" not in status:
        return None
    return {
        "cve_id": source_id,
        "exploited": status.get("exploited") is True,
        "publicly_disclosed": status.get("publicly_disclosed") is True,
        "exploitability": _str(status.get("exploitability"), 40),
        "month": _str(payload.get("month"), 8),
    }


def msrc_rows(source_id: str, payload: dict[str, Any]) -> list[dict[str, Any]]:
    """The ``vuln_affected`` rows of one CVE in Microsoft's Security Update Guide (``sources/msrc.py``): per
    product, the builds that fix it, and their KB articles."""
    if not CVE_ID.match(source_id):
        raise ValueError(f"not a CVE: {source_id!r}")
    fixes: dict[str, dict[str, str]] = defaultdict(dict)  # product → build → KB
    for item in payload.get("products") or []:
        name, build = str(item.get("name") or "").strip(), str(item.get("fixed") or "").strip()
        if name and build:
            fixes[name].setdefault(build[:100], str(item.get("kb") or "")[:20])
    rows = []
    for name, builds in fixes.items():
        key = vp_key("Microsoft", name)
        if key is None:
            continue
        rows.append(
            {
                "vuln_id": source_id,
                "feed": MSRC_FEED,
                "origin": "msrc",
                "key_type": "vp",
                "key": key[:400],
                "vendor": "Microsoft",
                "product": name[:1000],
                "package_name": None,
                "collection_url": None,
                "platforms": [],
                "default_status": None,
                "ranges": [{"status": "affected", "scheme": "generic", "fixed": build} for build in builds],
                "quality": "range",
                "note": None,
                "advisory": ", ".join(sorted({kb for kb in builds.values() if kb}))[:200] or None,
                "severity": None,
            }
        )
    return rows

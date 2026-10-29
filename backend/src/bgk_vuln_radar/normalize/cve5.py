"""CVE JSON 5 records (CVE List V5) → vulnerability, metrics and affected products.

What a record contributes:
- the CNA container: description, title, CWE, references, CVSS, ``affected``
  (vendor, product, package, platforms, versions, CPEs) and ``cpeApplicability``
- ADP containers, above all CISA's Vulnrichment: SSVC, CVSS and CWE where the
  CNA gave none, sometimes affected products and CPEs

Everything in a record is untrusted text from one of hundreds of CNAs: sizes
are capped, and URLs other than http(s) are dropped.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from bgk_vuln_radar.normalize.cpe import Cpe, parse_cpe
from bgk_vuln_radar.normalize.cvss import Metric, metrics_from, ssvc_from
from bgk_vuln_radar.normalize.keys import purl_key, purl_type_for, vp_key
from bgk_vuln_radar.normalize.ranges import Ranges, cpe_match_ranges, cve5_ranges

FEED = "cvelist"
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CWE = re.compile(r"\bCWE-\d{1,5}\b")
MAX_DESCRIPTION = 50_000
MAX_TITLE = 1_000
MAX_REFERENCES = 300
MAX_AFFECTED_ROWS = 5_000
MAX_TEXT = 1_000
_QUALITY_ORDER = ("unparseable", "all", "range", "missing")
#: Office for Mac's builds (16.96.25041326); Office on Windows has 16.0.19822.20180. Microsoft's
#: records name some Mac apps without "for Mac" ("Microsoft OneNote", CVE-2025-29822).
_MAC_OFFICE_BUILD = re.compile(r"^16\.\d{2,3}\.\d{8}$")


class Cve5Error(ValueError):
    """The record is not a usable CVE record."""


@dataclass(frozen=True, slots=True)
class NormalizedCve:
    vuln: dict[str, Any]
    metrics: list[Metric] = field(default_factory=list)
    affected: list[dict[str, Any]] = field(default_factory=list)

    @property
    def id(self) -> str:
        return str(self.vuln["id"])


def parse_datetime(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _text(value: object, limit: int = MAX_TEXT) -> str | None:
    return value.strip()[:limit] or None if isinstance(value, str) else None


def _english(entries: object) -> str:
    """The English entry of a ``descriptions``/``rejectedReasons`` list, else the first one."""
    if not isinstance(entries, list):
        return ""
    texts: list[tuple[str, str]] = []
    for entry in entries:
        value = entry.get("value") if isinstance(entry, dict) else None
        if isinstance(value, str) and value.strip():
            texts.append((str(entry.get("lang", "")).lower(), value))
    for wanted in (lambda lang: lang == "en", lambda lang: lang.startswith("en"), lambda lang: True):
        for lang, value in texts:
            if wanted(lang):
                return value.strip()[:MAX_DESCRIPTION]
    return ""


def _cwes(containers: list[dict[str, Any]]) -> list[str]:
    found: list[str] = []
    for container in containers:
        for problem in container.get("problemTypes") or []:
            descriptions = problem.get("descriptions") if isinstance(problem, dict) else None
            for description in descriptions if isinstance(descriptions, list) else []:
                if not isinstance(description, dict):
                    continue
                candidates = [description.get("cweId"), description.get("description")]
                for candidate in candidates:
                    for cwe in _CWE.findall(candidate) if isinstance(candidate, str) else []:
                        if cwe not in found:
                            found.append(cwe)
    return found[:20]


def _references(containers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_url: dict[str, dict[str, Any]] = {}
    for container in containers:
        for ref in container.get("references") or []:
            url = ref.get("url") if isinstance(ref, dict) else None
            if not isinstance(url, str) or not url.strip().lower().startswith(("https://", "http://")):
                continue
            url = url.strip()[:2000]
            entry = by_url.setdefault(url, {"url": url, "name": _text(ref.get("name"), 500), "tags": []})
            for tag in ref.get("tags") or []:
                if isinstance(tag, str) and tag not in entry["tags"]:
                    entry["tags"].append(tag[:100])
    return list(by_url.values())[:MAX_REFERENCES]


def _row(
    vuln_id: str,
    origin: str,
    key_type: str,
    key: str,
    item: dict[str, Any],
    ranges: Ranges,
    target: Cpe | None = None,
    feed: str = FEED,
) -> dict[str, Any]:
    platforms = [p.strip()[:100] for p in item.get("platforms") or [] if isinstance(p, str) and p.strip()]
    if target is not None and (system := _target(target)) and system not in platforms:
        platforms.append(system)
    if _mac_office(item.get("vendor"), ranges) and "macos" not in {p.lower() for p in platforms}:
        platforms.append("macOS")
    default = item.get("defaultStatus")
    return {
        "vuln_id": vuln_id,
        "feed": feed,
        "origin": origin,
        "key_type": key_type,
        "key": key[:400],
        "vendor": _text(item.get("vendor")),
        "product": _text(item.get("product")),
        "package_name": _text(item.get("packageName")),
        "collection_url": _text(item.get("collectionURL")),
        "platforms": platforms[:50],
        "default_status": default if default in ("affected", "unaffected", "unknown") else None,
        "ranges": ranges.intervals,
        "quality": ranges.quality,
        "note": ranges.note,
    }


def _affected_rows(vuln_id: str, origin: str, items: object) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        ranges = cve5_ranges(
            item.get("versions"),
            item.get("defaultStatus"),
            purl_type_for(item.get("collectionURL")),
            vendor=item.get("vendor"),
            product=item.get("product"),
        )
        keys: list[tuple[str, str]] = []
        if key := vp_key(item.get("vendor"), item.get("product")):
            keys.append(("vp", key))
        if key := purl_key(item.get("collectionURL"), item.get("packageName")):
            keys.append(("purl", key))
        rows.extend(_row(vuln_id, origin, key_type, key, item, ranges) for key_type, key in keys)
        cpes: dict[tuple[str, str], Cpe] = {}
        for value in item.get("cpes") or []:
            if cpe := parse_cpe(value):
                cpes.setdefault((cpe.key, _target(cpe)), cpe)
        rows.extend(_row(vuln_id, origin, "cpe", cpe.key, item, ranges, cpe) for cpe in cpes.values())
    return rows


def _mac_office(vendor: object, ranges: Ranges) -> bool:
    if not isinstance(vendor, str) or vendor.strip().lower() != "microsoft":
        return False
    bounds = ("fixed", "last_affected", "exact")
    return any(_MAC_OFFICE_BUILD.match(interval.get(bound) or "") for interval in ranges.intervals for bound in bounds)


def _target(cpe: Cpe) -> str:
    """The software a CPE runs on, as a platform (``macos``); empty for any."""
    return "" if cpe.target_sw in ("*", "-", "") else cpe.target_sw[:100]


def _cpe_matches(nodes: object, *, vulnerable: bool = True) -> list[dict[str, Any]]:
    """The vulnerable (or the other) ``cpeMatch`` entries of a configuration's nodes, nested ones included."""
    found: list[dict[str, Any]] = []
    for node in nodes if isinstance(nodes, list) else []:
        if not isinstance(node, dict) or node.get("negate") is True:
            continue
        found.extend(m for m in node.get("cpeMatch") or [] if isinstance(m, dict) and m.get("vulnerable") is vulnerable)
        found.extend(_cpe_matches(node.get("children"), vulnerable=vulnerable))
    return found


def _running_on(configuration: dict[str, Any]) -> tuple[str, ...]:
    """The systems an AND configuration limits its vulnerable products to: the operating systems
    beside them that are not vulnerable themselves (Firefox and Windows: Firefox on Windows)."""
    if str(configuration.get("operator", "")).upper() != "AND":
        return ()
    found: dict[str, None] = {}
    for match in _cpe_matches(configuration.get("nodes"), vulnerable=False):
        cpe = parse_cpe(match.get("criteria"))
        if cpe is not None and cpe.part == "o":
            found[cpe.product_name.replace("_", " ")[:100]] = None
    return tuple(found)[:20]


def applicability_rows(vuln_id: str, origin: str, configurations: object, *, feed: str = FEED) -> list[dict[str, Any]]:
    """CPE configurations (CVE ``cpeApplicability``, NVD's ``configurations``) → one row per CPE product,
    target software and system it runs on; the intervals of all its matches together.

    Microsoft's Office for Mac is ``office_365`` on ``macos``: its builds (16.114...)
    must not meet Office on Windows (16.0...). NVD writes "Firefox on Windows" as an AND of
    Firefox (vulnerable) and Windows (not): such rows name the system as their platform.
    """
    merged: dict[tuple[str, str, tuple[str, ...]], dict[str, Any]] = {}
    for configuration in configurations if isinstance(configurations, list) else []:
        if not isinstance(configuration, dict):
            continue
        systems = _running_on(configuration)
        for match in _cpe_matches(configuration.get("nodes")):
            cpe = parse_cpe(match.get("criteria"))
            if cpe is None:
                continue
            ranges = cpe_match_ranges(match, cpe)
            ident = (cpe.key, _target(cpe), systems)
            row = merged.get(ident)
            if row is None:
                item = {"vendor": cpe.vendor_name, "product": cpe.product_name, "platforms": list(systems)}
                merged[ident] = _row(vuln_id, origin, "cpe", cpe.key, item, ranges, cpe, feed=feed)
                continue
            row["ranges"] = row["ranges"] + ranges.intervals
            row["quality"] = min(row["quality"], ranges.quality, key=_QUALITY_ORDER.index)
            notes = [n for n in (row["note"], ranges.note) if n]
            row["note"] = "; ".join(dict.fromkeys(notes))[:1000] or None
    return list(merged.values())


def bounded(affected: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """At most ``MAX_AFFECTED_ROWS`` rows, none with a version list too long for its column."""
    if len(affected) > MAX_AFFECTED_ROWS:
        affected = affected[:MAX_AFFECTED_ROWS]
        affected[-1] = {**affected[-1], "note": f"record truncated to {MAX_AFFECTED_ROWS} affected entries"}
    for row in affected:
        # Bound the JSON column too: some CNAs list hundreds of single versions.
        if len(json.dumps(row["ranges"])) > 200_000:
            row.update(ranges=[], quality="unparseable", note="version list too long")
    return affected


def parse_cve5(record: object) -> NormalizedCve:
    """Normalise one CVE JSON 5 record.

    Raises:
        Cve5Error: Not a CVE record, or without a valid ID or state.
    """
    if not isinstance(record, dict):
        raise Cve5Error("not an object")
    meta = record.get("cveMetadata")
    containers = record.get("containers")
    if not isinstance(meta, dict) or not isinstance(containers, dict):
        raise Cve5Error("no cveMetadata or containers")
    vuln_id = str(meta.get("cveId", "")).strip().upper()
    if not CVE_ID.match(vuln_id):
        raise Cve5Error(f"invalid cveId {meta.get('cveId')!r}")
    state = str(meta.get("state", "")).upper()
    if state not in ("PUBLISHED", "REJECTED"):
        raise Cve5Error(f"state {meta.get('state')!r}")

    cna_value = containers.get("cna")
    cna: dict[str, Any] = cna_value if isinstance(cna_value, dict) else {}
    adps = [adp for adp in containers.get("adp") or [] if isinstance(adp, dict)]
    vuln: dict[str, Any] = {
        "id": vuln_id,
        "state": state.lower(),
        "assigner": _text(meta.get("assignerShortName"), 64),
        "title": None,
        "description": "",
        "published_at": parse_datetime(meta.get("datePublished")),
        "updated_at": parse_datetime(meta.get("dateUpdated")) or parse_datetime(meta.get("datePublished")),
        "cwes": [],
        "references": [],
        "ssvc_exploitation": None,
        "ssvc_automatable": None,
        "ssvc_technical_impact": None,
    }
    if state == "REJECTED":
        vuln["description"] = _english(cna.get("rejectedReasons"))
        return NormalizedCve(vuln)

    vuln["title"] = _text(cna.get("title"), MAX_TITLE)
    vuln["description"] = _english(cna.get("descriptions"))
    vuln["cwes"] = _cwes([cna, *adps])
    vuln["references"] = _references([cna, *adps])

    metrics = metrics_from(cna.get("metrics"), "cna")
    affected = _affected_rows(vuln_id, "cna", cna.get("affected"))
    affected += applicability_rows(vuln_id, "cna:cpeApplicability", cna.get("cpeApplicability"))
    for adp in adps:
        provider_meta = adp.get("providerMetadata")
        name = provider_meta.get("shortName") if isinstance(provider_meta, dict) else None
        provider = f"adp:{str(name)[:56]}" if isinstance(name, str) and name.strip() else "adp:unknown"
        metrics += metrics_from(adp.get("metrics"), provider)
        affected += _affected_rows(vuln_id, provider, adp.get("affected"))
        affected += applicability_rows(vuln_id, f"{provider}:cpeApplicability", adp.get("cpeApplicability"))
        if vuln["ssvc_exploitation"] is None and (ssvc := ssvc_from(adp.get("metrics"))):
            vuln["ssvc_exploitation"] = ssvc.get("exploitation")
            vuln["ssvc_automatable"] = ssvc.get("automatable")
            vuln["ssvc_technical_impact"] = ssvc.get("technical_impact")

    # One metric per provider and version (the primary key), the first one wins.
    unique: dict[tuple[str, str], Metric] = {}
    for metric in metrics:
        unique.setdefault((metric.provider, metric.version), metric)
    return NormalizedCve(vuln, list(unique.values()), bounded(affected))

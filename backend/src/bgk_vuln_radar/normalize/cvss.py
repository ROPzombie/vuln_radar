"""CVSS metrics and SSVC decisions from CVE records, and which metric to show."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

#: Keys of a CVE 5 ``metrics`` entry → CVSS version.
METRIC_KEYS = {"cvssV4_0": "4.0", "cvssV3_1": "3.1", "cvssV3_0": "3.0", "cvssV2_0": "2.0"}
_ATTACK_VECTORS = {"N": "NETWORK", "A": "ADJACENT", "L": "LOCAL", "P": "PHYSICAL"}
_AV = re.compile(r"(?:^|/)AV:([NALP])(?:/|$)")
_SSVC_POINTS = {"Exploitation": "exploitation", "Automatable": "automatable", "Technical Impact": "technical_impact"}


@dataclass(frozen=True, slots=True)
class Metric:
    provider: str
    version: str
    score: float
    severity: str | None
    vector: str | None


def severity_for(score: float, version: str) -> str:
    """The qualitative rating of a base score (CVSS 2.0 has no "critical")."""
    if version == "2.0":
        return "LOW" if score < 4.0 else "MEDIUM" if score < 7.0 else "HIGH"
    if score == 0:
        return "NONE"
    return "LOW" if score < 4.0 else "MEDIUM" if score < 7.0 else "HIGH" if score < 9.0 else "CRITICAL"


def metrics_from(entries: object, provider: str) -> list[Metric]:
    """The CVSS metrics of one container; the first one of each version counts."""
    found: dict[str, Metric] = {}
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        for key, version in METRIC_KEYS.items():
            data = entry.get(key)
            if not isinstance(data, dict) or version in found:
                continue
            score = data.get("baseScore")
            if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 10:
                continue
            severity = data.get("baseSeverity")
            vector = data.get("vectorString")
            found[version] = Metric(
                provider=provider,
                version=version,
                score=float(score),
                severity=severity.upper() if isinstance(severity, str) else severity_for(float(score), version),
                vector=vector[:512] if isinstance(vector, str) else None,
            )
    return list(found.values())


def _rank(metric: Metric) -> tuple[bool, int, int]:
    provider = 0 if metric.provider == "cna" else 1 if metric.provider.startswith("adp:") else 2
    # CISA's ADP is the one whose scores are meant to fill in for the CNA.
    if metric.provider.startswith("adp:") and metric.provider != "adp:CISA-ADP":
        provider = 3
    version = {"4.0": 0, "3.1": 1, "3.0": 2}.get(metric.version, 3)
    return metric.version == "2.0", provider, version


def display_metric(metrics: list[Metric]) -> Metric | None:
    """The metric to show: the CNA's (4.0, 3.1, 3.0), else CISA's, else NVD's; CVSS 2.0 last."""
    return min(metrics, key=_rank, default=None)


def attack_vector(vector: str | None) -> str | None:
    match = _AV.search(vector or "")
    return _ATTACK_VECTORS[match.group(1)] if match else None


def ssvc_from(entries: object) -> dict[str, str] | None:
    """CISA's SSVC decision points from a container's ``metrics`` (``other``, type ``ssvc``)."""
    for entry in entries if isinstance(entries, list) else []:
        other = entry.get("other") if isinstance(entry, dict) else None
        if not isinstance(other, dict) or str(other.get("type", "")).lower() != "ssvc":
            continue
        content: Any = other.get("content")
        options = content.get("options") if isinstance(content, dict) else None
        decisions: dict[str, str] = {}
        for option in options if isinstance(options, list) else []:
            for name, value in option.items() if isinstance(option, dict) else ():
                if name in _SSVC_POINTS and isinstance(value, str):
                    decisions[_SSVC_POINTS[name]] = value.lower()[:16]
        if decisions:
            return decisions
    return None

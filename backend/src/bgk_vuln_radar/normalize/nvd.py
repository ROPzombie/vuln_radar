"""NVD's records (feed ``nvd``) → NVD's CVSS metrics, its status and its CPE configurations.

A record holds what ``sources/nvd.py`` kept: the status (``Analyzed``,
``Modified``, ``Awaiting Analysis``, ``Deferred``, ``Rejected``, ...), the dates,
NVD's own metrics and the configurations. The configurations become affected
products under CPE keys (``vuln_affected``, feed ``nvd``), next to the CVE
record's; the metrics count among the others when the score to show is chosen
(the CNA's first, NVD's after CISA's).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from bgk_vuln_radar.normalize.cve5 import CVE_ID, applicability_rows, bounded, parse_datetime
from bgk_vuln_radar.normalize.cvss import Metric, severity_for

FEED = "nvd"
#: The provider of NVD's metrics in ``vuln_metric``.
PROVIDER = "nvd"
#: The origin of NVD's rows in ``vuln_affected``.
ORIGIN = "nvd"
#: The source NVD names for what it states itself; the other metrics are the CNAs' (in the CVE list).
NVD_SOURCE = "nvd@nist.gov"
REJECTED = "Rejected"
#: NVD's metric lists, by CVSS version.
METRICS = {"cvssMetricV40": "4.0", "cvssMetricV31": "3.1", "cvssMetricV30": "3.0", "cvssMetricV2": "2.0"}


class NvdError(ValueError):
    """The record is not a usable NVD record."""


@dataclass(frozen=True, slots=True)
class NormalizedNvd:
    id: str
    status: str | None
    published: datetime | None
    metrics: list[Metric] = field(default_factory=list)
    affected: list[dict[str, Any]] = field(default_factory=list)


def _metrics(metrics: object) -> list[Metric]:
    """NVD's own metrics, the first of each CVSS version."""
    found: dict[str, Metric] = {}
    for key, version in METRICS.items():
        entries = metrics.get(key) if isinstance(metrics, dict) else None
        for entry in entries if isinstance(entries, list) else []:
            data = entry.get("cvssData") if isinstance(entry, dict) else None
            if version in found or not isinstance(data, dict) or entry.get("source") != NVD_SOURCE:
                continue
            score = data.get("baseScore")
            if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 10:
                continue
            # CVSS 2.0 has the rating beside its data, the later versions inside.
            severity = data.get("baseSeverity") or entry.get("baseSeverity")
            vector = data.get("vectorString")
            found[version] = Metric(
                provider=PROVIDER,
                version=version,
                score=float(score),
                severity=severity.upper()[:16] if isinstance(severity, str) else severity_for(float(score), version),
                vector=vector[:512] if isinstance(vector, str) else None,
            )
    return list(found.values())


def parse_nvd(record: object) -> NormalizedNvd:
    """Normalise one NVD record as ``sources/nvd.py`` keeps it.

    Raises:
        NvdError: Not a record, or without a valid CVE ID.
    """
    if not isinstance(record, dict):
        raise NvdError("not an object")
    vuln_id = str(record.get("id", "")).strip().upper()
    if not CVE_ID.match(vuln_id):
        raise NvdError(f"invalid id {record.get('id')!r}")
    status = record.get("vulnStatus")
    status = status.strip()[:32] or None if isinstance(status, str) else None
    published = parse_datetime(record.get("published"))
    if status == REJECTED:
        return NormalizedNvd(vuln_id, status, published)
    return NormalizedNvd(
        vuln_id,
        status,
        published,
        _metrics(record.get("metrics")),
        bounded(applicability_rows(vuln_id, ORIGIN, record.get("configurations"), feed=FEED)),
    )

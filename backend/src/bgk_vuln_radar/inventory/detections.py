"""Rapid7's detections: which CVEs InsightVM found on each site's and team's machines.

Read on the worker without internet access, from the vulnerability export's
``asset_vulnerability`` table (``VULNERABILITY_PREFIX``): one row per machine, vulnerability, check and
port, about 12 million a day. Only four columns are read: the asset ID (to
count machines and assign them to sites and teams, in memory only), the Rapid7
vulnerability ID, its CVEs and the first-found time. ``proof``, descriptions,
ports and host data are never read. What comes out are counts per site, team
and CVE (docs/PLAN.md, section 5).

The rows stay in pyarrow: machines and vulnerabilities become numbers, each
batch is reduced to distinct (vulnerability, machine) pairs, and each site's
pairs are joined with the CVEs of their vulnerabilities and counted.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.parquet as pq

from bgk_vuln_radar.inventory.rapid7 import Machines, SiteStack
from bgk_vuln_radar.normalize.cve5 import CVE_ID

#: The only columns read. ``proof``, ``description``, ``port`` and host data never are.
VULNERABILITY_COLUMNS = ["assetId", "vulnId", "cves", "firstFoundTimestamp"]
_BATCH = 262_144


@dataclass(slots=True)
class Detections:
    """What an export's detections say, by machine index. Exists only while an import runs."""

    #: Distinct (vulnerability, machine) pairs, with the earliest first-found time.
    pairs: pa.Table
    #: (vulnerability, CVE) for every vulnerability that names CVEs.
    cves: pa.Table
    #: The Rapid7 vulnerability IDs, by index.
    names: list[str]
    #: Rows of the table, usable or not.
    rows: int = 0


@dataclass(frozen=True, slots=True)
class Detection:
    """A CVE found on machines of a site."""

    cve_id: str
    rapid7_ids: list[str]
    machines: int
    first_found: datetime | None
    #: Per team of the site with machines among them: how many, the Rapid7 vulnerabilities found there
    #: and the first-found time on them.
    teams: dict[uuid.UUID, tuple[int, list[str], datetime | None]]


_PAIRS = pa.schema([("vuln", pa.int32()), ("machine", pa.int32()), ("found", pa.timestamp("us"))])


def _distinct(table: pa.Table) -> pa.Table:
    """Distinct (vulnerability, machine) pairs with the earliest first-found time."""
    reduced = table.group_by(["vuln", "machine"]).aggregate([("found", "min")])
    return reduced.select(["vuln", "machine", "found_min"]).rename_columns(_PAIRS.names).cast(_PAIRS)


def read_detections(paths: Iterable[Path], machines: Machines) -> Detections:
    """Every row of the ``asset_vulnerability`` table, reduced to distinct pairs; unknown machines left out."""
    assets = pa.array(list(machines.index), pa.string())  # by machine index: insertion order
    names: list[str] = []
    index: dict[str, int] = {}
    cves_of: dict[int, str] = {}
    pairs: list[pa.Table] = []
    rows = 0
    for path in paths:
        for batch in pq.ParquetFile(path).iter_batches(columns=VULNERABILITY_COLUMNS, batch_size=_BATCH):
            rows += batch.num_rows
            vulns = batch.column("vulnId")
            for name in pc.unique(vulns).to_pylist():
                if name and name not in index:
                    index[name] = len(names)
                    names.append(name)
            table = pa.table(
                {
                    "vuln": pc.index_in(vulns, value_set=pa.array(names, pa.string())),
                    "machine": pc.index_in(batch.column("assetId"), value_set=assets),
                    "found": pc.cast(batch.column("firstFoundTimestamp"), pa.timestamp("us")),
                    "cves": pc.binary_join(pc.cast(batch.column("cves"), pa.list_(pa.string())), ","),
                }
            )
            table = table.filter(pc.and_(pc.is_valid(table["vuln"]), pc.is_valid(table["machine"])))
            # A vulnerability names the same CVEs on every row.
            named = table.filter(pc.greater(pc.utf8_length(table["cves"]), 0))
            texts = named.group_by("vuln").aggregate([("cves", "min")])
            for vuln, text in zip(texts["vuln"].to_pylist(), texts["cves_min"].to_pylist(), strict=True):
                cves_of.setdefault(vuln, text)
            pairs.append(_distinct(named))
    combined = pa.concat_tables(pairs) if pairs else _PAIRS.empty_table()
    vuln_cves = [
        (vuln, cve)
        for vuln, text in cves_of.items()
        for cve in {part.strip().upper() for part in text.split(",")}
        if CVE_ID.match(cve)
    ]
    return Detections(
        pairs=_distinct(combined),
        cves=pa.table(
            {
                "vuln": pa.array([vuln for vuln, _ in vuln_cves], pa.int32()),
                "cve": pa.array([cve for _, cve in vuln_cves], pa.string()),
            }
        ),
        names=names,
        rows=rows,
    )


def _utc(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=UTC) if value is not None else None


def _machines_in(table: pa.Table, machines: Iterable[int]) -> pa.Table:
    return table.filter(pc.is_in(table["machine"], value_set=pa.array(sorted(machines), pa.int32())))


def site_detections(detections: Detections, stack: SiteStack) -> list[Detection]:
    """The CVEs found on the site's machines, with the machines of each team."""
    found = _machines_in(detections.pairs, stack.machines).join(detections.cves, keys="vuln", join_type="inner")
    if found.num_rows == 0:
        return []
    per_cve = found.group_by("cve").aggregate([("machine", "count_distinct"), ("found", "min"), ("vuln", "distinct")])
    teams: dict[str, dict[uuid.UUID, tuple[int, list[str], datetime | None]]] = {}
    for team, machines in stack.team_machines.items():
        if not machines:
            continue
        counted = (
            _machines_in(found, machines)
            .group_by("cve")
            .aggregate([("machine", "count_distinct"), ("vuln", "distinct"), ("found", "min")])
        )
        for row in counted.to_pylist():
            names = sorted(detections.names[vuln] for vuln in row["vuln_distinct"])
            teams.setdefault(row["cve"], {})[team] = (row["machine_count_distinct"], names, _utc(row["found_min"]))
    return [
        Detection(
            cve_id=row["cve"],
            rapid7_ids=sorted(detections.names[vuln] for vuln in row["vuln_distinct"]),
            machines=row["machine_count_distinct"],
            first_found=_utc(row["found_min"]),
            teams=teams.get(row["cve"], {}),
        )
        for row in per_cve.to_pylist()
    ]

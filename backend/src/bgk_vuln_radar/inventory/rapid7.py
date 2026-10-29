"""Rapid7 Bulk Export: download (worker-egress) and aggregation (worker).

Stage 1 runs on worker-egress, which has the key and internet access. pyR7ivm
starts (or reuses) the software export and the vulnerability export, waits for
both and downloads ``asset_software`` and, of the vulnerability export, the
``asset`` and ``asset_vulnerability`` tables, into the run's folder on the
staging volume.

Stage 2 runs on the worker without internet access. It reads only the columns it
needs, never host names, IPs or MACs, and aggregates the machines of each site
into software entries. No machine leaves this module: what comes out are
entries with the number of machines they were found on.
"""

from __future__ import annotations

import hashlib
import uuid
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq
from pyr7ivm.export import BulkExport

from bgk_vuln_radar import __version__
from bgk_vuln_radar.inventory.platforms import exposure_of, platform_name

SOFTWARE_PREFIX = "asset_software"
ASSET_PREFIX = "asset"
#: Rapid7's detections (``inventory/detections.py``).
VULNERABILITY_PREFIX = "asset_vulnerability"
#: The only columns read. ``hostName``, ``ip``, ``mac``, ``agentId`` and the cloud IDs never are.
SOFTWARE_COLUMNS = ["assetId", "vendor", "product", "version", "family", "type", "certainty"]
ASSET_COLUMNS = ["assetId", "osFamily", "osVendor", "osProduct", "osVersion", "osType", "assetGroups"]
OS_FAMILY = "Operating System"


@dataclass(frozen=True, slots=True)
class Downloaded:
    software_export_id: str
    asset_export_id: str


def run_dir(staging: Path, run_id: int) -> Path:
    return staging / f"run-{run_id}"


def table_files(directory: Path, prefix: str) -> list[Path]:
    return sorted((directory / prefix).glob("*.parquet"))


def download(
    api_key: str,
    region: str,
    directory: Path,
    *,
    timeout: float,
    client: Callable[..., BulkExport] = BulkExport,
) -> Downloaded:
    """Stage 1: export and download the three tables into ``directory``. Blocks; run it in a thread."""
    with client(api_key, region, vendor="BGK IT", product="bgk-vuln-radar", build=__version__) as bulk:
        # A running export of the same type is reused (Rapid7 allows one at a time).
        software_id = bulk.exports.create_software_export()
        asset_id = bulk.exports.create_vulnerability_export()
        bulk.exports.wait(software_id, timeout=timeout)
        bulk.exports.wait(asset_id, timeout=timeout)
        bulk.exports.download(software_id, directory, prefixes=[SOFTWARE_PREFIX])
        bulk.exports.download(asset_id, directory, prefixes=[ASSET_PREFIX, VULNERABILITY_PREFIX])
    return Downloaded(software_id, asset_id)


def _text(value: Any, limit: int = 300) -> str:
    return str(value).strip()[:limit] if value is not None else ""


@dataclass(slots=True)
class Machines:
    """The machines of one export, by index. Exists only while an import runs."""

    index: dict[str, int] = field(default_factory=dict)
    platforms: list[str] = field(default_factory=list)
    os_families: list[str] = field(default_factory=list)
    os_types: list[str] = field(default_factory=list)
    #: (vendor, product, version) of each machine's OS; product is empty if unknown.
    oses: list[tuple[str, str, str]] = field(default_factory=list)
    groups: list[frozenset[str]] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.platforms)


def read_machines(paths: Iterable[Path]) -> Machines:
    machines = Machines()
    for path in paths:
        for batch in pq.ParquetFile(path).iter_batches(columns=ASSET_COLUMNS, batch_size=8192):
            for row in batch.to_pylist():
                asset_id = row["assetId"]
                if not asset_id or asset_id in machines.index:
                    continue
                family, vendor = _text(row["osFamily"], 50), _text(row["osVendor"])
                product, version = _text(row["osProduct"]), _text(row["osVersion"], 200)
                machines.index[asset_id] = len(machines)
                machines.platforms.append(platform_name(family, vendor, product, version)[:200])
                machines.os_families.append(family)
                machines.os_types.append(_text(row["osType"], 50))
                machines.oses.append((vendor, product, version))
                machines.groups.append(frozenset(_text(g, 200) for g in row["assetGroups"] or [] if g))
    return machines


@dataclass(frozen=True, slots=True)
class Installation:
    """One software package on one machine (by index)."""

    machine: int
    vendor: str
    product: str
    version: str
    family: str
    type: str
    certainty: float


def read_installations(paths: Iterable[Path], machines: Machines) -> Iterator[Installation | None]:
    """Every row of the software table; ``None`` for rows that cannot be used (no product, unknown machine)."""
    for path in paths:
        for batch in pq.ParquetFile(path).iter_batches(columns=SOFTWARE_COLUMNS, batch_size=65536):
            for row in batch.to_pylist():
                machine = machines.index.get(row["assetId"])
                product = _text(row["product"])
                if machine is None or not product:
                    yield None
                    continue
                certainty = row["certainty"]
                yield Installation(
                    machine,
                    _text(row["vendor"]),
                    product,
                    _text(row["version"], 200),
                    _text(row["family"], 200),
                    _text(row["type"], 100),
                    float(certainty) if certainty is not None else 1.0,
                )


@dataclass(frozen=True, slots=True)
class Selection:
    """The asset groups of a site and of each of its teams."""

    site_id: uuid.UUID
    groups: frozenset[str]
    teams: Mapping[uuid.UUID, frozenset[str]]


def entry_key(vendor: str, product: str, version: str, platform: str, exposure: str, *, is_os: bool = False) -> str:
    """What makes a software entry, of any source (``Software.key``)."""
    parts = (vendor, product, version, platform, exposure, "os" if is_os else "")
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()


@dataclass(slots=True)
class Entry:
    vendor: str
    product: str
    version: str
    family: str
    type: str
    platform: str
    os_family: str
    exposure: str
    is_os: bool
    machines: set[int] = field(default_factory=set)
    os_types: set[str] = field(default_factory=set)
    certainty: float = 0.0

    @property
    def key(self) -> str:
        return entry_key(self.vendor, self.product, self.version, self.platform, self.exposure, is_os=self.is_os)

    @property
    def os_type(self) -> str:
        types = self.os_types - {""}
        return types.pop() if len(types) == 1 else ("mixed" if types else "")


@dataclass(slots=True)
class SiteStack:
    """A site's software, aggregated from its machines (which are then forgotten)."""

    selection: Selection
    machines: set[int] = field(default_factory=set)
    machines_with_software: set[int] = field(default_factory=set)
    entries: dict[tuple[str, ...], Entry] = field(default_factory=dict)
    team_machines: dict[uuid.UUID, set[int]] = field(default_factory=dict)
    #: Machines of the site per asset group.
    group_machines: Counter[str] = field(default_factory=Counter)

    def team_installations(self, entry: Entry) -> dict[uuid.UUID, int]:
        counts = {team: len(entry.machines & machines) for team, machines in self.team_machines.items()}
        return {team: count for team, count in counts.items() if count}

    def add(self, machine: int, entry: Entry, os_type: str, certainty: float) -> None:
        key = (entry.vendor, entry.product, entry.version, entry.platform, entry.exposure, str(entry.is_os))
        known = self.entries.setdefault(key, entry)
        known.machines.add(machine)
        known.os_types.add(os_type)
        known.certainty = max(known.certainty, certainty)


@dataclass(slots=True)
class Aggregate:
    stacks: list[SiteStack]
    #: Rows of the software table, usable or not.
    rows: int = 0
    #: Machines (of the whole export) with at least one software row.
    machines_with_software: set[int] = field(default_factory=set)


def aggregate(
    machines: Machines,
    installations: Iterable[Installation | None],
    selections: Sequence[Selection],
    exposure_groups: Mapping[str, str],
) -> Aggregate:
    exposures = [exposure_of(groups, exposure_groups) for groups in machines.groups]
    result = Aggregate([SiteStack(selection) for selection in selections])
    stacks_of: list[list[SiteStack]] = [[] for _ in range(len(machines))]
    for stack in result.stacks:
        selection = stack.selection
        stack.team_machines = {team: set() for team in selection.teams}
        for machine, groups in enumerate(machines.groups):
            if not groups & selection.groups:
                continue
            stack.machines.add(machine)
            stacks_of[machine].append(stack)
            stack.group_machines.update(groups)
            for team, team_groups in selection.teams.items():
                if groups & team_groups:
                    stack.team_machines[team].add(machine)
            # The OS itself is an entry: Rapid7 records it on the machine, not as software.
            vendor, product, version = machines.oses[machine]
            if product:
                os_entry = Entry(
                    vendor,
                    product,
                    version,
                    OS_FAMILY,
                    OS_FAMILY,
                    machines.platforms[machine],
                    machines.os_families[machine],
                    exposures[machine],
                    is_os=True,
                )
                stack.add(machine, os_entry, machines.os_types[machine], 1.0)

    for installation in installations:
        result.rows += 1
        if installation is None:
            continue
        machine = installation.machine
        result.machines_with_software.add(machine)
        for stack in stacks_of[machine]:
            stack.machines_with_software.add(machine)
            entry = Entry(
                installation.vendor,
                installation.product,
                installation.version,
                installation.family,
                installation.type,
                machines.platforms[machine],
                machines.os_families[machine],
                exposures[machine],
                is_os=False,
            )
            stack.add(machine, entry, machines.os_types[machine], installation.certainty)
    return result


def group_sets(machines: Machines, machines_with_software: set[int]) -> list[tuple[list[str], int, int]]:
    """Machines (and those with a software list) per combination of asset groups: the catalog."""
    totals: Counter[frozenset[str]] = Counter(machines.groups)
    with_software: Counter[frozenset[str]] = Counter(machines.groups[m] for m in machines_with_software)
    return [(sorted(groups), count, with_software[groups]) for groups, count in totals.items()]

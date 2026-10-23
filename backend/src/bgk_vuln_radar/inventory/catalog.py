"""Questions about asset groups, answered from the catalog of the last export (counts only)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Sequence
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.models import Rapid7GroupSet


@dataclass(frozen=True, slots=True)
class GroupSet:
    groups: frozenset[str]
    machines: int
    machines_with_software: int


async def load_group_sets(db: AsyncSession) -> list[GroupSet]:
    rows = await db.scalars(select(Rapid7GroupSet))
    return [GroupSet(frozenset(row.groups), row.machines, row.machines_with_software) for row in rows]


def group_totals(sets: Sequence[GroupSet]) -> dict[str, tuple[int, int]]:
    """Machines and machines with a software list, per asset group."""
    machines: Counter[str] = Counter()
    with_software: Counter[str] = Counter()
    for entry in sets:
        for group in entry.groups:
            machines[group] += entry.machines
            with_software[group] += entry.machines_with_software
    return {group: (machines[group], with_software[group]) for group in machines}


def selected(sets: Sequence[GroupSet], groups: Collection[str]) -> list[GroupSet]:
    """The group sets whose machines a selection of groups matches."""
    wanted = frozenset(groups)
    return [entry for entry in sets if entry.groups & wanted]


def groups_within(sets: Sequence[GroupSet], groups: Collection[str]) -> dict[str, int]:
    """Machines per asset group among the machines a selection matches (a site's groups)."""
    counts: Counter[str] = Counter()
    for entry in selected(sets, groups):
        for group in entry.groups:
            counts[group] += entry.machines
    return dict(counts)

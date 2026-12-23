"""A site is matched a batch of its software at a time. What a matching finds does not depend on the cut:
the matching tests run with one batch and with a batch per entry (``conftest.MATCHING_TESTS``). Here: how the
software is cut, and a matching that stops between two batches."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.matching import engine
from bgk_vuln_radar.matching.engine import _batches, _Entry, _weights, match_site
from bgk_vuln_radar.models import Finding, FindingEvent, SiteMatch, Software
from findings_scenario import cve, two_teams

pytestmark = pytest.mark.db


def entry(number: int, *keys: str) -> _Entry:
    return _Entry(
        id=uuid.UUID(int=number),
        vendor="Acme",
        product="",
        version="1.0",
        platform="",
        exposure="internal",
        lookups=[("vp", key) for key in keys],
    )


def cut(entries: list[_Entry], weights: dict[int, int]) -> list[list[int]]:
    by_id = {uuid.UUID(int=number): weight for number, weight in weights.items()}
    return [[item.id.int for item in batch] for batch in _batches(entries, by_id)]


def test_batches_are_cut_by_weight(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(engine, "_BATCH_WEIGHT", 100)
    entries = [entry(1, "acme:a"), entry(2, "acme:b"), entry(3, "acme:c"), entry(4, "acme:d"), entry(5, "acme:e")]
    assert cut(entries, {1: 40, 2: 40, 3: 40, 4: 500, 5: 10}) == [[1, 2], [3], [4], [5]]  # 4 is one by itself
    assert cut(entries, {}) == [[1, 2, 3, 4, 5]]  # nothing known about them: nothing to hold
    assert cut([], {}) == []


def test_batches_are_cut_by_number(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(engine, "_BATCH_ENTRIES", 2)
    assert cut([entry(number, f"acme:{number}") for number in range(1, 6)], {}) == [[1, 2], [3, 4], [5]]


def test_entries_of_one_product_follow_each_other() -> None:
    """Whatever the order they come in: the rows under their key are read once per batch, not once per version."""
    entries = [entry(1, "google:chrome"), entry(2, "acme:a"), entry(3, "google:chrome"), entry(4, "acme:a")]
    assert cut(entries, {}) == [[2, 4, 1, 3]]


async def test_an_entry_weighs_what_it_brings_into_memory(sessionmaker: async_sessionmaker[AsyncSession]) -> None:
    found = await two_teams(sessionmaker)  # Widget 1.0: two CVEs, two findings; Gadget 4.0: one and one
    async with sessionmaker() as db:
        rows = await db.execute(select(Software.product, Software.id))
        software = {product: software_id for product, software_id in rows}
        entries = [
            entry(software["Widget"].int, "acme:widget"),
            entry(software["Gadget"].int, "acme:gadget"),
            entry(7, "acme:unknown"),
        ]
        weights = await _weights(db, found["site"], entries)
    assert weights == {software["Widget"]: 4, software["Gadget"]: 2, uuid.UUID(int=7): 0}


async def events(sessionmaker: async_sessionmaker[AsyncSession]) -> list[tuple[str, str]]:
    async with sessionmaker() as db:
        rows = await db.execute(
            select(Finding.vuln_id, FindingEvent.kind).join(Finding, Finding.id == FindingEvent.finding_id)
        )
        return sorted((vuln_id, kind) for vuln_id, kind in rows)


async def test_a_matching_stopped_midway_is_finished_by_the_next(
    sessionmaker: async_sessionmaker[AsyncSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """An update stops the worker in the middle of a site. The batches it wrote stand, the site's record is
    as before, and the next matching does the rest: each new finding is news once."""
    found = await two_teams(sessionmaker)
    site = found["site"]
    await cve(sessionmaker, "CVE-2026-1003", "Widget", "3.0", 9.8)
    await cve(sessionmaker, "CVE-2026-2002", "Gadget", "6.0", 9.8)
    async with sessionmaker() as db:
        before = await db.get(SiteMatch, site)
        assert before is not None
        last = before.matched_at
    monkeypatch.setattr(engine, "_BATCH_ENTRIES", 1)
    write, calls = engine._write, 0

    async def stopped(*args: Any, **kwargs: Any) -> tuple[int, int, int]:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise ConnectionError("the worker is stopped")
        return await write(*args, **kwargs)

    monkeypatch.setattr(engine, "_write", stopped)
    with pytest.raises(ConnectionError):
        await match_site(sessionmaker, site)
    assert await events(sessionmaker) == [("CVE-2026-2002", "new")]  # Gadget's batch (acme:gadget) came first
    async with sessionmaker() as db:
        record = await db.get(SiteMatch, site)
        assert record is not None and (record.matched_at, record.findings) == (last, 3)

    monkeypatch.setattr(engine, "_write", write)
    summary = await match_site(sessionmaker, site)
    assert (summary.findings, summary.new, summary.news) == (5, 1, 1)
    assert await events(sessionmaker) == [("CVE-2026-1003", "new"), ("CVE-2026-2002", "new")]
    again = await match_site(sessionmaker, site)
    assert (again.findings, again.new, again.news) == (5, 0, 0)

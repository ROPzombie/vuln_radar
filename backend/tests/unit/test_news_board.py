"""What the board asks the inventory: the names of its stories (news/board.py)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from bgk_vuln_radar.models import NewsArticle
from bgk_vuln_radar.news import board
from bgk_vuln_radar.news.board import _Cluster, _containing, _names_asked

NOW = datetime(2026, 12, 3, 12, tzinfo=UTC)


def story(hours_ago: float, *names: str) -> _Cluster:
    told = NewsArticle(
        feed="heise", guid=f"{hours_ago}", title=" ".join(names), published=NOW - timedelta(hours=hours_ago)
    )
    return _Cluster("story", None, [told], names=list(names))


def test_each_name_is_asked_once_the_newest_stories_first() -> None:
    clusters = [story(50, "vaultix", "zetaware"), _Cluster("cve", "CVE-2026-0001"), story(2, "zetaware", "corvex")]
    assert _names_asked(clusters) == ["zetaware", "corvex", "vaultix"]


def test_past_the_limit_the_oldest_stories_go_unasked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(board, "MAX_NAMES", 3)
    clusters = [story(hours, f"name{hours}") for hours in (30, 1, 20, 10, 40)]
    assert _names_asked(clusters) == ["name1", "name10", "name20"]


def test_a_name_is_looked_for_as_it_is_written() -> None:
    assert _containing("zetaware") == "%zetaware%"
    # LIKE's own signs stand for themselves.
    assert _containing("100%_a\\b") == "%100\\%\\_a\\\\b%"

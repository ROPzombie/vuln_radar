from __future__ import annotations

from datetime import timedelta

import pytest

from bgk_vuln_radar.models import SourceState
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.sources.bsi_wid import BsiWid
from bgk_vuln_radar.sources.cvelist import CveListV5
from bgk_vuln_radar.sources.euvd import EuvdVulnerabilities
from bgk_vuln_radar.sources.exploitdb import ExploitDb
from bgk_vuln_radar.sources.health import evaluate
from bgk_vuln_radar.sources.kev import CisaKev
from bgk_vuln_radar.sources.msrc import MsrcUpdates
from bgk_vuln_radar.sources.nvd import NvdCves

NOW = utcnow()


def state(**values: object) -> SourceState:
    defaults: dict[str, object] = {"name": "cisa_kev", "enabled": True, "consecutive_failures": 0}
    return SourceState(**{**defaults, **values})


@pytest.mark.parametrize(
    ("source_state", "expected"),
    [
        (None, "never_run"),
        (state(), "never_run"),
        (state(last_success_at=NOW - timedelta(minutes=50)), "ok"),
        (state(last_success_at=NOW - timedelta(hours=3)), "stale"),
        (state(last_success_at=NOW - timedelta(minutes=5), consecutive_failures=3), "failing"),
        (state(last_success_at=NOW, enabled=False), "disabled"),
    ],
)
def test_status(source_state: SourceState | None, expected: str) -> None:
    assert evaluate(CisaKev, source_state, NOW, None).status == expected


def test_far_fewer_records_than_usual_is_an_anomaly() -> None:
    healthy = state(last_success_at=NOW, records_last_run=1700)
    shrunk = state(last_success_at=NOW, records_last_run=12)
    assert not evaluate(CisaKev, healthy, NOW, 1750.0).anomaly
    assert evaluate(CisaKev, shrunk, NOW, 1750.0).anomaly
    assert not evaluate(CisaKev, shrunk, NOW, None).anomaly  # no history yet


def test_growing_daily_deltas_are_no_anomaly() -> None:
    """CVE List V5's delta starts empty at midnight: one record at 01:00 is normal."""
    just_after_midnight = state(name="cvelist", last_success_at=NOW, records_last_run=1)
    assert not evaluate(CveListV5, just_after_midnight, NOW, 120.0).anomaly


def test_a_source_that_never_succeeded_fails_at_once() -> None:
    """Its first runs must not hide behind "never run"."""
    first_failure = state(consecutive_failures=1, last_error="FeedHTTPError: GET ... answered 403")
    assert evaluate(CisaKev, first_failure, NOW, None).status == "failing"
    # One that succeeded before gets three tries before it counts as failing.
    flapping = state(last_success_at=NOW - timedelta(minutes=50), consecutive_failures=1)
    assert evaluate(CisaKev, flapping, NOW, None).status == "ok"


def test_running_only_while_the_lease_lives() -> None:
    started = NOW - timedelta(minutes=4)
    live = state(lease_until=NOW + timedelta(minutes=10))
    assert evaluate(CisaKev, live, NOW, None, started).running_since == started
    lapsed = state(lease_until=NOW - timedelta(minutes=1))  # the run's worker died
    assert evaluate(CisaKev, lapsed, NOW, None, started).running_since is None
    assert evaluate(CisaKev, live, NOW, None, None).running_since is None


def test_feeds_that_walk_then_bring_changes_have_no_steady_volume() -> None:
    """Their first load brings thousands a run, later runs a few: no anomaly in that (seen on 2026-10-29)."""
    assert not any(c.steady_volume for c in (EuvdVulnerabilities, BsiWid, MsrcUpdates, NvdCves, CveListV5))
    assert CisaKev.steady_volume and ExploitDb.steady_volume  # full lists each time

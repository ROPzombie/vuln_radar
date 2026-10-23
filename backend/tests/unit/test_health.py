from __future__ import annotations

from datetime import timedelta

import pytest

from bgk_vuln_radar.models import SourceState
from bgk_vuln_radar.models.base import utcnow
from bgk_vuln_radar.sources.health import evaluate
from bgk_vuln_radar.sources.kev import CisaKev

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

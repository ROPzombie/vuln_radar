"""Failed jobs are tried again within minutes, then left to their schedule."""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace

from bgk_vuln_radar.worker.app import RETRY, RetryBehind


def test_failed_jobs_are_retried_within_minutes() -> None:
    waits = []
    for attempts in range(4):
        decision = RETRY.get_retry_decision(exception=RuntimeError(), job=SimpleNamespace(attempts=attempts))  # type: ignore[arg-type]
        assert decision is None or decision.retry_at is not None
        waits.append(None if decision is None else round((decision.retry_at - datetime.now(UTC)).total_seconds() / 60))
    assert waits == [1, 5, 9, None]  # minutes; the old strategy waited 1 minute, 1 hour, then 60 hours


def test_a_failed_matching_is_retried_behind_the_sites_that_wait() -> None:
    """The same waits, each time with a lower priority: see ``RetryBehind``."""
    retry = RetryBehind()
    seen = []
    for attempts, priority in ((0, 0), (1, -1), (2, -2), (3, -3)):
        job = SimpleNamespace(attempts=attempts, priority=priority)
        decision = retry.get_retry_decision(exception=RuntimeError(), job=job)  # type: ignore[arg-type]
        if decision is None:
            seen.append(None)
            continue
        assert decision.retry_at is not None and decision.lock is None and decision.queue is None
        seen.append((round((decision.retry_at - datetime.now(UTC)).total_seconds() / 60), decision.priority))
    assert seen == [(1, -1), (5, -2), (9, -3), None]

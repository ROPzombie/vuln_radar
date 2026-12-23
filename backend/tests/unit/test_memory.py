"""The process's memory as the kernel counts it, for the matching's log line."""

from __future__ import annotations

import sys

import pytest

from bgk_vuln_radar.core import memory

linux = pytest.mark.skipif(sys.platform != "linux", reason="reads /proc")


@linux
def test_the_peak_follows_what_was_held_since_the_reset() -> None:
    memory.reset_peak()
    before = memory.peak_mib()
    assert before is not None and before > 0
    held = bytearray(64 * 1024 * 1024)
    held[::4096] = b"x" * len(held[::4096])  # touch every page: only then it counts
    during = memory.peak_mib()
    assert during is not None and during >= before + 60
    del held
    assert memory.peak_mib() == during  # a high-water mark: it stays ...
    memory.reset_peak()
    after = memory.peak_mib()
    assert after is not None and after < during  # ... until the next job resets it


def test_nothing_is_known_where_the_system_does_not_tell(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(*args: object, **kwargs: object) -> None:
        raise FileNotFoundError

    monkeypatch.setattr("builtins.open", missing)
    memory.reset_peak()
    assert memory.peak_mib() is None

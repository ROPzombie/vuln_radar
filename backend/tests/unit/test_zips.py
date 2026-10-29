"""Reading feed archives: patterns, size caps, and the one inner archive of the CVE baseline."""

from __future__ import annotations

import io
import re
import zipfile
from pathlib import Path

import pytest

from bgk_vuln_radar.sources.base import FeedFormatError
from bgk_vuln_radar.sources.zips import Limits, extract_single, iter_members

JSON = re.compile(r"\.json$")


def make_zip(members: dict[str, bytes], compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def test_members_matching_the_pattern_are_read() -> None:
    archive = zipfile.ZipFile(io.BytesIO(make_zip({"a.json": b"{}", "notes.txt": b"x", "dir/b.json": b"[]"})))
    members = list(iter_members(archive, JSON, Limits(100, 1000, 10)))
    assert [(m.name, m.data) for m in members] == [("a.json", b"{}"), ("dir/b.json", b"[]")]


def test_an_oversized_member_is_skipped_with_a_reason() -> None:
    archive = zipfile.ZipFile(io.BytesIO(make_zip({"big.json": b"x" * 200, "ok.json": b"{}"})))
    members = list(iter_members(archive, JSON, Limits(100, 1000, 10)))
    assert members[0].data is None and members[0].problem is not None and "100" in members[0].problem
    assert members[1].data == b"{}"


def test_a_lying_central_directory_does_not_beat_the_cap() -> None:
    """A member that claims to be small but inflates to a lot stops at the cap."""
    data = make_zip({"bomb.json": b"0" * 1_000_000})
    archive = zipfile.ZipFile(io.BytesIO(data))
    archive.infolist()[0].file_size = 10  # what an attacker can write into the directory
    members = list(iter_members(archive, JSON, Limits(1000, 10_000, 10)))
    assert members[0].data is None and members[0].problem is not None and "damaged" in members[0].problem


def test_total_and_count_limits_fail_the_archive() -> None:
    archive = zipfile.ZipFile(io.BytesIO(make_zip({f"{i}.json": b"x" * 60 for i in range(5)})))
    with pytest.raises(FeedFormatError, match="bytes"):
        list(iter_members(archive, JSON, Limits(100, 200, 10)))
    with pytest.raises(FeedFormatError, match="members"):
        list(iter_members(archive, JSON, Limits(100, 10_000, 3)))


def test_extract_single(tmp_path: Path) -> None:
    inner = make_zip({"cves/2026/1xxx/CVE-2026-1000.json": b"{}"})
    outer = tmp_path / "outer.zip"
    outer.write_bytes(make_zip({"cves.zip": inner}))
    target = extract_single(outer, re.compile(r"\.zip$"), tmp_path / "inner.zip", max_bytes=10_000)
    assert target.read_bytes() == inner


def test_extract_single_refuses_surprises(tmp_path: Path) -> None:
    pattern = re.compile(r"\.zip$")
    two = tmp_path / "two.zip"
    two.write_bytes(make_zip({"a.zip": b"1", "b.zip": b"2"}))
    with pytest.raises(FeedFormatError, match="found 2"):
        extract_single(two, pattern, tmp_path / "x.zip", max_bytes=100)
    big = tmp_path / "big.zip"
    big.write_bytes(make_zip({"cves.zip": b"x" * 500}))
    with pytest.raises(FeedFormatError, match="larger"):
        extract_single(big, pattern, tmp_path / "y.zip", max_bytes=100)
    broken = tmp_path / "broken.zip"
    broken.write_bytes(b"not a zip")
    with pytest.raises(FeedFormatError, match="not a valid ZIP"):
        extract_single(broken, pattern, tmp_path / "z.zip", max_bytes=100)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["big.zip", "broken.zip", "two.zip"]

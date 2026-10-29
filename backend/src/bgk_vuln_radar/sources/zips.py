"""Reading ZIP archives from feeds without trusting them.

- Members are read one at a time into memory, each with a size cap, and only
  if their name matches the expected pattern. Nothing is extracted to disk,
  except one inner archive (the CVE List V5 baseline is a ZIP inside a ZIP).
- The central directory states sizes, but it comes from the feed: the caps are
  enforced again on the bytes actually decompressed, so a ZIP bomb stops at
  the cap instead of filling memory or disk.
"""

from __future__ import annotations

import re
import shutil
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from bgk_vuln_radar.sources.base import FeedFormatError

_COPY_CHUNK = 1024 * 1024


@dataclass(frozen=True, slots=True)
class Member:
    """A member's content, or why it was skipped (``data`` is None then)."""

    name: str
    data: bytes | None
    problem: str | None = None


@dataclass(frozen=True, slots=True)
class Limits:
    max_member_bytes: int
    max_total_bytes: int
    max_members: int


def iter_members(archive: zipfile.ZipFile, pattern: re.Pattern[str], limits: Limits) -> Iterator[Member]:
    """The members whose name matches ``pattern``, in archive order.

    Raises:
        FeedFormatError: More matching members, or more bytes in total, than ``limits`` allow.
    """
    total = 0
    count = 0
    for info in archive.infolist():
        if info.is_dir() or not pattern.search(info.filename):
            continue
        count += 1
        if count > limits.max_members:
            raise FeedFormatError(f"archive has more than {limits.max_members} members")
        if info.file_size > limits.max_member_bytes:
            yield Member(info.filename, None, f"member larger than {limits.max_member_bytes} bytes")
            continue
        try:
            with archive.open(info) as stream:
                data = stream.read(limits.max_member_bytes + 1)
        except (zipfile.BadZipFile, zlib.error, EOFError) as exc:
            # zipfile reads no further than the stated size and then checks the CRC.
            yield Member(info.filename, None, f"damaged member: {exc}")
            continue
        if len(data) > limits.max_member_bytes:
            yield Member(info.filename, None, f"member larger than {limits.max_member_bytes} bytes")
            continue
        total += len(data)
        if total > limits.max_total_bytes:
            raise FeedFormatError(f"archive holds more than {limits.max_total_bytes} bytes")
        yield Member(info.filename, data)


def extract_single(outer: Path, pattern: re.Pattern[str], destination: Path, *, max_bytes: int) -> Path:
    """Copy the one member of ``outer`` matching ``pattern`` to the new file ``destination``.

    Raises:
        FeedFormatError: Not exactly one matching member, or it is larger than ``max_bytes``.
    """
    try:
        with zipfile.ZipFile(outer) as archive:
            matches = [info for info in archive.infolist() if not info.is_dir() and pattern.search(info.filename)]
            if len(matches) != 1:
                raise FeedFormatError(f"expected one member matching {pattern.pattern}, found {len(matches)}")
            if matches[0].file_size > max_bytes:
                raise FeedFormatError(f"{matches[0].filename} is larger than {max_bytes} bytes")
            with archive.open(matches[0]) as source, destination.open("xb") as target:
                copied = 0
                while chunk := source.read(_COPY_CHUNK):
                    copied += len(chunk)
                    if copied > max_bytes:
                        raise FeedFormatError(f"{matches[0].filename} is larger than {max_bytes} bytes")
                    target.write(chunk)
    except zipfile.BadZipFile as exc:
        destination.unlink(missing_ok=True)
        raise FeedFormatError(f"{outer.name} is not a valid ZIP archive: {exc}") from exc
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
    return destination


def remove_quietly(*paths: Path | None) -> None:
    for path in paths:
        if path is None:
            continue
        if path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
        else:
            path.unlink(missing_ok=True)

"""OVAL files of Ubuntu, Oracle Linux and AlmaLinux: what the radar reads from them."""

from __future__ import annotations

import bz2
import io
from typing import Any

import pytest

from bgk_vuln_radar.sources.oval import OvalError, kernel_pattern, parse_rpm, parse_ubuntu

from conftest import FIXTURES

OVAL = FIXTURES / "oval"
MiB = 1024 * 1024


def ubuntu() -> dict[str, dict[str, Any]]:
    with (OVAL / "ubuntu-jammy.xml").open("rb") as stream:
        result = parse_ubuntu(stream, "22.04", max_bytes=MiB)
    assert result.problems == [("22.04:oval:com.ubuntu.jammy:def:999", "a definition without a CVE")]
    return dict(result.records)


def test_ubuntu_fixed_and_unfixed_packages() -> None:
    records = ubuntu()
    assert records["22.04:CVE-2024-6387"] == {
        "cve": "CVE-2024-6387",
        "priority": "high",
        "usns": ["USN-6859-1"],
        "published": "2024-07-01",
        "packages": [["openssh", "1:8.9p1-3ubuntu0.10"]],
        "kernels": [],
    }
    # No state: "might be affected and may need fixing".
    assert records["22.04:CVE-2002-2439"]["packages"] == [["gcc-arm-none-eabi", None], ["gcc-mingw-w64", None]]


def test_ubuntu_kernels() -> None:
    records = ubuntu()
    assert records["22.04:CVE-2024-38618"]["kernels"] == [
        ["linux", "0:5.15.0-121"],
        ["linux-allwinner-5.19", None],  # tested alone: affected, no fix
        ["linux-riscv", None],
        ["linux-hwe-6.8", "0:6.8.0-45"],
    ]
    assert records["22.04:CVE-2024-38618"]["usns"] == ["USN-6951-1", "USN-6953-1"]
    assert records["22.04:kernels"]["kernels"] == {
        "linux": {"version": "5.15.0", "flavors": ["generic", "generic-64k", "generic-lpae", "lowlatency"]},
        "linux-allwinner-5.19": {"version": "5.19.0", "flavors": ["allwinner"]},
        "linux-hwe-6.8": {"version": "6.8.0", "flavors": ["generic", "generic-64k"]},
        "linux-riscv": {"version": "5.15.0", "flavors": ["generic"]},
    }


def test_ubuntu_package_catalogue() -> None:
    assert ubuntu()["22.04:packages"]["packages"] == {
        "gcc-arm-none-eabi": ["gcc-arm-none-eabi", "gcc-arm-none-eabi-source"],
        "gcc-mingw-w64": ["g++-mingw-w64"],
        "openssh": ["openssh-client", "openssh-server", "openssh-sftp-server"],
        "vim": ["vim", "vim-common"],
    }


def test_kernel_patterns() -> None:
    assert kernel_pattern(r"5\.15\.0\-\d+(\-aws|\-aws\-64k)") == ("5.15.0", ["aws", "aws-64k"])
    assert kernel_pattern(r"5\.15\.0\-\d+(.*)") is None
    assert kernel_pattern(r"(a+)+$") is None


def oracle() -> tuple[dict[str, dict[str, Any]], list[tuple[str, str]]]:
    with (OVAL / "oracle-ol9.xml").open("rb") as stream:
        result = parse_rpm(stream, "9", advisory_sources=frozenset({"elsa"}), max_bytes=MiB)
    return dict(result.records), result.problems


def test_oracle_advisories_of_the_release() -> None:
    records, _ = oracle()
    # The el8-only advisory and the bug fix advisory without CVEs are left out.
    assert sorted(records) == ["9:ELSA-2024-12468", "9:ELSA-2026-500399", "9:ELSA-2026-9001"]
    assert records["9:ELSA-2024-12468"] == {
        "advisory": "ELSA-2024-12468",
        "cves": ["CVE-2024-6387"],
        "severity": "important",
        "title": "ELSA-2024-12468: openssh security update (IMPORTANT)",
        "issued": "2024-07-01",
        "packages": [
            {"name": "openssh", "fixed": ["0:8.7p1-38.0.2.el9"], "stream": None},
            {"name": "openssh-clients", "fixed": ["0:8.7p1-38.0.2.el9"], "stream": None},
        ],
    }


def test_oracle_kernel_streams() -> None:
    records, problems = oracle()
    assert records["9:ELSA-2026-500399"]["packages"] == [
        {"name": "cri-o", "fixed": ["0:1.26.4-1.el9"], "stream": "1.26."},
        {"name": "kernel-uek", "fixed": ["0:5.15.0-325.221.6.4.el9uek"], "stream": "5.15.0"},
        {"name": "kernel-uek", "fixed": ["0:6.12.0-207.111.5.4.el9uek"], "stream": "6.12.0"},  # not the el10 build
    ]
    assert problems == [("9:ELSA-2026-500399", "odd: version pattern '^(1|2)\\\\..*'")]


def test_almalinux_builds_for_several_minor_releases() -> None:
    with (OVAL / "almalinux-9.xml").open("rb") as stream:
        result = parse_rpm(stream, "9", advisory_sources=frozenset({"ALSA"}), max_bytes=MiB)
    (source_id, record), *_ = result.records
    assert source_id == "9:ALSA-2025:3713"
    assert record["packages"] == [
        {"name": "webkit2gtk3", "fixed": ["0:2.48.1-1.el9_5", "0:2.48.1-1.el9_6"], "stream": None}
    ]


def test_hostile_xml_is_refused() -> None:
    bomb = (
        b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]>'
        b"<oval_definitions>&b;</oval_definitions>"
    )
    with pytest.raises(OvalError, match="not readable"):
        parse_ubuntu(io.BytesIO(bomb), "22.04", max_bytes=MiB)


def test_size_cap() -> None:
    with (OVAL / "ubuntu-jammy.xml").open("rb") as stream, pytest.raises(OvalError, match="more than 1000 bytes"):
        parse_ubuntu(stream, "22.04", max_bytes=1000)


def test_truncated_and_empty_files() -> None:
    packed = bz2.compress((OVAL / "almalinux-9.xml").read_bytes())
    with pytest.raises(OvalError, match="not readable"):
        parse_rpm(bz2.BZ2File(io.BytesIO(packed[: len(packed) // 2])), "9", advisory_sources=frozenset(), max_bytes=MiB)
    with pytest.raises(OvalError, match="no OVAL definitions"):
        parse_rpm(io.BytesIO(b"<oval_definitions/>"), "9", advisory_sources=frozenset(), max_bytes=MiB)

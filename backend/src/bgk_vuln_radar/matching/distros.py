"""The Linux distributions the radar has advisory data for, and how to recognise their packages.

Distro packages are matched only against their own distribution's advisories
for the machine's release, never against upstream version ranges: the
distributions backport fixes, so "openssh 8.9p1" can be fixed on Ubuntu while
upstream calls 8.9p1 vulnerable.

Rapid7 names a machine's OS as vendor, product and version ("Ubuntu",
"Linux", "22.04"), which ``inventory/platforms.py`` turns into the platform
"Ubuntu Linux 22.04". Packages of the distribution carry the vendor "Ubuntu"
(or "Debian"); RPMs carry "Linux". A release is written ``<distro>:<release>``:
``ubuntu:22.04``, ``oracle:9``, ``almalinux:9``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from bgk_vuln_radar.normalize.keys import normalize_name


@dataclass(frozen=True, slots=True)
class Distro:
    id: str
    title: str
    #: The version scheme of its packages.
    scheme: str
    #: The platform name; group 1 is the release, if Rapid7 knows it.
    platform: re.Pattern[str]
    #: Its advisories name source packages, to which installed packages map (Ubuntu);
    #: otherwise they name the installed packages themselves (the RPM distributions).
    by_source: bool
    #: Fetched when the inventory has the distribution but no release of it.
    default_releases: tuple[str, ...]


UBUNTU = Distro(
    "ubuntu",
    "Ubuntu",
    "deb",
    re.compile(r"^ubuntu(?: linux)?(?: (\d+\.\d+)(?:\.\d+)?)?$", re.I),
    True,
    ("22.04", "24.04"),
)
ORACLE = Distro(
    "oracle", "Oracle Linux", "rpm", re.compile(r"^oracle linux(?: (\d+)(?:\.\d+)*)?$", re.I), False, ("9",)
)
ALMALINUX = Distro(
    "almalinux", "AlmaLinux", "rpm", re.compile(r"^almalinux(?: linux)?(?: (\d+)(?:\.\d+)*)?$", re.I), False, ("9",)
)
DISTROS: tuple[Distro, ...] = (UBUNTU, ORACLE, ALMALINUX)
BY_ID = {distro.id: distro for distro in DISTROS}

#: Rapid7's vendors of distro packages: Ubuntu and Debian packages carry the
#: distribution's name, RPMs "Linux". Debian has no advisory data yet; its
#: packages are recognised so they are never matched against upstream ranges.
PACKAGE_VENDORS = frozenset({"ubuntu", "debian", "linux"})

#: Ubuntu releases with Canonical OVAL data, by version.
UBUNTU_CODENAMES = {
    "14.04": "trusty",
    "16.04": "xenial",
    "18.04": "bionic",
    "20.04": "focal",
    "22.04": "jammy",
    "24.04": "noble",
    "24.10": "oracular",
    "25.04": "plucky",
    "25.10": "questing",
    "26.04": "resolute",
    "26.10": "stonking",
}

#: An installed Ubuntu kernel: ``linux-image-5.15.0-161-generic`` is kernel
#: release ``5.15.0-161-generic``, as ``uname -r`` shows it. Modules, headers
#: and tools of the same kernel are left out: one kernel, one set of findings.
_KERNEL_IMAGE = re.compile(r"^linux-image-(?:unsigned-)?(\d+(?:\.\d+)+-\d+-[a-z0-9]+(?:-[a-z0-9]+)*)$")
_KERNEL_RELEASE = re.compile(r"^(\d+(?:\.\d+)+)-(\d+)-([a-z0-9]+(?:-[a-z0-9]+)*)$")
#: The distribution's tag in an RPM release: ``el9``, ``el9_4``, ``el9uek``.
_DIST_TAG = re.compile(r"\.(el\d+(?:_\d+)*(?:uek)?)(?![0-9a-z_])")


def distro_of(platform: str) -> tuple[Distro, str | None] | None:
    """The distribution and release of a platform: "Oracle Linux 9.6" → Oracle Linux, "9".

    The release is None when Rapid7 knows the distribution but not its release ("Ubuntu Linux").
    """
    text = platform.strip()
    for distro in DISTROS:
        match = distro.platform.match(text)
        if match:
            return distro, match.group(1)
    return None


def release_key(distro: Distro, release: str) -> str:
    return f"{distro.id}:{release}"


def is_distro_package(vendor: str, *, is_os: bool) -> bool:
    """A package of the distribution itself, as opposed to software installed on top of it."""
    return not is_os and normalize_name(vendor, vendor=True) in PACKAGE_VENDORS


def kernel_release(package: str) -> str | None:
    """The kernel release of an Ubuntu kernel image package, else None."""
    match = _KERNEL_IMAGE.match(package.strip())
    return match.group(1) if match else None


def split_kernel_release(release: str) -> tuple[str, str, str] | None:
    """``5.15.0-161-generic`` → ``("5.15.0", "161", "generic")``: version, ABI and flavour."""
    match = _KERNEL_RELEASE.match(release)
    return (match.group(1), match.group(2), match.group(3)) if match else None


def dist_tag(version: str) -> str | None:
    """The distribution tag of an RPM version: ``0:2.48.1-1.el9_5`` → ``el9_5``."""
    match = _DIST_TAG.search(version)
    return match.group(1) if match else None


def for_release(version: str, major: str) -> bool:
    """Whether an RPM version was built for release ``major`` (no tag at all: it cannot be told, so yes)."""
    tag = dist_tag(version)
    return tag is None or re.match(rf"el{re.escape(major)}(?![0-9])", tag) is not None

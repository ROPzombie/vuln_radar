"""Platforms and exposures: what a software entry keeps of the machines it was found on."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping

#: Higher is more exposed; a machine in several exposure groups takes the highest.
EXPOSURE_RANK = {"internet-facing": 3, "dmz": 2, "internal": 1}
_RELEASE = re.compile(r"\d+(?:\.\d+)?")


def platform_name(family: str, vendor: str, product: str, version: str) -> str:
    """The OS a software entry runs on, coarse enough to group by, exact enough for distro packages.

    "Microsoft Windows Server 2022", "Ubuntu Linux 24.04", "Oracle Linux 9.6";
    empty if Rapid7 does not know the OS. Windows leaves out the version: its build
    changes with every update, and the OS's own entry keeps it. Other systems keep
    their release (major.minor), which decides the advisories of distro packages.
    """
    product = product.strip()
    vendor = vendor.strip()
    if not product:
        return ""
    if not vendor or product.lower().startswith(vendor.lower()):
        name = product
    elif product.lower() in vendor.lower():  # vendor "AlmaLinux", product "Linux"
        name = vendor
    else:
        name = f"{vendor} {product}"
    if family.strip().lower() == "windows":
        return name
    release = _RELEASE.match(version.strip())
    return f"{name} {release.group()}" if release else name


def exposure_of(groups: Iterable[str], exposure_groups: Mapping[str, str]) -> str:
    """The most exposed exposure among a machine's asset groups, or ``unknown``."""
    best = "unknown"
    for group in groups:
        exposure = exposure_groups.get(group)
        if exposure is not None and EXPOSURE_RANK[exposure] > EXPOSURE_RANK.get(best, 0):
            best = exposure
    return best

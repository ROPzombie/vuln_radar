"""Distro advisories (``sources/distro_oval.py``) → affected products under the key type ``distro``.

- **Ubuntu:** per release and CVE a row for each source package, keyed
  ``ubuntu:22.04/src:openssh``, with the fixed version(s), or status
  ``unknown`` for "might be affected, no fix yet". The kernels' CVEs become
  ``kernel_affected`` rows. The release's catalogue says which installed
  packages belong to which source (``distro_package``) and how each kernel
  runs (``distro_kernel``).
- **Oracle Linux, AlmaLinux:** per release and advisory a row for each CVE and
  package, keyed ``oracle:9/openssh-clients``. The intervals are alternative
  builds of one fix (for el9_5 and el9_6, say); the matcher picks the build
  of the installed version's minor release.

Each record replaces only its own rows (by release and CVE, or by release and
advisory).
"""

from __future__ import annotations

from typing import Any

from bgk_vuln_radar.matching.distros import BY_ID
from bgk_vuln_radar.normalize.cve5 import CVE_ID

UBUNTU_FEED = "ubuntu_oval"
#: The RPM distributions' feeds, with the distribution they describe.
RPM_FEEDS = {"oracle_oval": "oracle", "almalinux_oval": "almalinux"}
UNFIXED_NOTE = "might be affected; no fix yet"


class OvalRecordError(ValueError):
    """The record is not a usable distro advisory."""


def split_source_id(source_id: str) -> tuple[str, str]:
    """``22.04:CVE-2024-6387`` → ``("22.04", "CVE-2024-6387")``."""
    release, colon, rest = source_id.partition(":")
    if not colon or not release or not rest:
        raise OvalRecordError(f"unexpected record ID {source_id!r}")
    return release, rest


def _row(
    vuln_id: str,
    feed: str,
    release: str,
    package: str,
    ranges: list[dict[str, str]],
    *,
    key: str,
    vendor: str,
    advisory: object,
    severity: object,
    quality: str = "range",
    note: str | None = None,
) -> dict[str, Any]:
    return {
        "vuln_id": vuln_id,
        "feed": feed,
        "origin": release,
        "key_type": "distro",
        "key": key[:400],
        "vendor": vendor,
        "product": package[:1000],
        "package_name": package[:1000],
        "collection_url": None,
        "platforms": [],
        "default_status": None,
        "ranges": ranges,
        "quality": quality,
        "note": note,
        "advisory": str(advisory)[:200] if advisory else None,
        "severity": str(severity)[:16] if severity else None,
    }


def ubuntu_rows(release: str, payload: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The ``vuln_affected`` and ``kernel_affected`` rows of one Ubuntu CVE record of ``release`` (``ubuntu:22.04``)."""
    cve = str(payload.get("cve", ""))
    if not CVE_ID.match(cve):
        raise OvalRecordError(f"invalid CVE {cve!r}")
    priority = payload.get("priority")
    advisory = ", ".join(str(usn) for usn in payload.get("usns") or [])
    fixes: dict[str, set[str]] = {}
    for source, fixed in payload.get("packages") or []:
        fixes.setdefault(str(source), set())
        if fixed:
            fixes[str(source)].add(str(fixed))
    rows: list[dict[str, Any]] = []
    for source, fixed_versions in fixes.items():
        key = f"{release}/src:{source}"
        if fixed_versions:
            # Several fixes of one source (the archive's and Ubuntu Pro's): any of them fixes it.
            ranges = [{"status": "affected", "scheme": "deb", "fixed": v} for v in sorted(fixed_versions)]
            rows.append(
                _row(
                    cve,
                    UBUNTU_FEED,
                    release,
                    source,
                    ranges,
                    key=key,
                    vendor="Ubuntu",
                    advisory=advisory,
                    severity=priority,
                )
            )
        else:
            rows.append(
                _row(
                    cve,
                    UBUNTU_FEED,
                    release,
                    source,
                    [{"status": "unknown", "scheme": "deb"}],
                    key=key,
                    vendor="Ubuntu",
                    advisory=advisory,
                    severity=priority,
                    quality="all",
                    note=UNFIXED_NOTE,
                )
            )
    kernels: dict[str, str | None] = {}
    for name, fixed in payload.get("kernels") or []:
        if kernels.get(str(name)) is None:
            kernels[str(name)] = str(fixed) if fixed else None
    kernel_rows = [
        {"release": release, "kernel": name[:100], "vuln_id": cve, "fixed": fixed, "severity": priority}
        for name, fixed in kernels.items()
    ]
    return rows, kernel_rows


def ubuntu_catalogue(release: str, kind: str, payload: dict[str, Any]) -> list[dict[str, Any]]:
    """``distro_package`` (``kind`` "packages") or ``distro_kernel`` rows (``kind`` "kernels") of a release."""
    if kind == "packages":
        seen: dict[str, str] = {}
        for source, binaries in (payload.get("packages") or {}).items():
            for binary in binaries:
                seen.setdefault(str(binary)[:200], str(source)[:200])
        return [{"release": release, "name": name, "source": source} for name, source in seen.items()]
    if kind == "kernels":
        return [
            {
                "release": release,
                "name": str(name)[:100],
                "version": str(kernel.get("version", ""))[:40],
                "flavors": [str(f)[:60] for f in kernel.get("flavors") or []],
            }
            for name, kernel in (payload.get("kernels") or {}).items()
            if isinstance(kernel, dict) and kernel.get("version")
        ]
    raise OvalRecordError(f"unknown catalogue {kind!r}")


def rpm_rows(feed: str, release: str, payload: dict[str, Any]) -> list[dict[str, Any]]:
    """The ``vuln_affected`` rows of one Oracle Linux or AlmaLinux advisory of ``release`` (``oracle:9``)."""
    advisory = str(payload.get("advisory") or "")
    cves = [str(cve) for cve in payload.get("cves") or [] if CVE_ID.match(str(cve))]
    if not advisory or not cves:
        raise OvalRecordError("an advisory without ID or CVEs")
    vendor = BY_ID[RPM_FEEDS[feed]].title
    rows: list[dict[str, Any]] = []
    for package in payload.get("packages") or []:
        name = str(package.get("name") or "")
        fixed = [str(v) for v in package.get("fixed") or [] if v]
        if not name or not fixed:
            continue
        stream = {"stream": str(package["stream"])} if package.get("stream") else {}
        ranges = [{"status": "affected", "scheme": "rpm", "fixed": v, **stream} for v in fixed]
        rows.extend(
            _row(
                cve,
                feed,
                release,
                name,
                ranges,
                key=f"{release}/{name}",
                vendor=vendor,
                advisory=advisory,
                severity=payload.get("severity"),
            )
            for cve in cves
        )
    return rows

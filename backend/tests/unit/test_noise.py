"""Noise filters: which kinds of software Rapid7 reports a site leaves out."""

from __future__ import annotations

from bgk_vuln_radar.inventory.noise import filtered
from bgk_vuln_radar.models.site import NOISE_DEFAULTS


def test_kinds_by_type_and_family() -> None:
    assert filtered("Application Management", "Intune Store App", NOISE_DEFAULTS)
    assert not filtered("Application Management", "Win32 App", NOISE_DEFAULTS)  # the family narrows the type
    assert filtered("Browser Add-On", "", NOISE_DEFAULTS)
    assert filtered("Browser Add-On", "Chrome", NOISE_DEFAULTS)  # no family named: any
    assert not filtered("Middleware", "Java", NOISE_DEFAULTS)
    # Software Rapid7 gives no type is named by its family, never all of it at once.
    assert filtered("", "MSXML", [{"type": "", "family": "MSXML"}])
    assert not filtered("", "OpenSSL", [{"type": "", "family": "MSXML"}])
    assert not filtered("", "", [{"type": "", "family": ""}])

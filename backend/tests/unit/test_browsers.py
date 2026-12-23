"""Which software the browsers' 60-day window is for (``matching/browsers.py``)."""

from __future__ import annotations

import pytest

from bgk_vuln_radar.identity.normalize import canonical
from bgk_vuln_radar.identity.seeds import ALIASES
from bgk_vuln_radar.matching.browsers import BROWSERS, is_browser


@pytest.mark.parametrize(
    "lookups",
    [
        [("vp", "google:chrome"), ("cpe", "google:chrome")],
        [("vp", "mozilla:firefox")],
        [("cpe", "mozilla:firefox_esr")],
        [("vp", "microsoft:microsoft edge (chromium-based)")],
        [("cpe", "microsoft:edge_chromium")],
        [("vp", "acme:widget"), ("vp", "google:chrome")],  # a site's rule mapped an odd name to Chrome
    ],
)
def test_the_browsers_by_the_products_they_were_identified_as(lookups: list[tuple[str, str]]) -> None:
    assert is_browser(lookups)


@pytest.mark.parametrize(
    "lookups",
    [
        [],
        [("vp", "google:chrome os")],
        [("vp", "google:chrome remote desktop host")],
        [("vp", "microsoft:edge webview2 runtime")],
        [("vp", "mozilla:thunderbird")],
        [("vp", "adobe:acrobat reader")],
        [("distro", "ubuntu:22.04/firefox")],  # a distribution's package: its advisories name the fixed build
    ],
)
def test_other_software_is_not_a_browser(lookups: list[tuple[str, str]]) -> None:
    assert not is_browser(lookups)


def test_every_name_of_edge_in_the_alias_list_is_a_browser() -> None:
    """The alias list sends Edge to the names Microsoft, NVD and CISA use: the window must know them all."""
    for key in ALIASES[("microsoft", "edge")].keys:
        key_type, _, name = key.partition(":")
        assert is_browser([(key_type, name)]), key


def test_the_inventorys_names_resolve_to_the_browsers() -> None:
    names = [
        ("Google", "Google Chrome"),
        ("Google LLC", "Chrome"),
        ("Microsoft Corporation", "Microsoft Edge"),
        ("Mozilla", "Mozilla Firefox (x64 en-US)"),
        ("Mozilla", "Mozilla Firefox ESR (x64 de)"),
    ]
    for vendor, product in names:
        name = canonical(vendor, product)
        assert (name.vendor, name.product) in BROWSERS, (vendor, product)

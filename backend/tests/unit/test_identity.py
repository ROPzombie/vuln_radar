"""Identity resolution: canonical names, the resolver's order, and the systems a statement is about."""

from __future__ import annotations

import pytest

from bgk_vuln_radar.identity.index import vendor_from_product
from bgk_vuln_radar.identity.normalize import canonical, canonical_vendor
from bgk_vuln_radar.identity.resolve import Resolver, split_key, watch_key
from bgk_vuln_radar.matching.systems import applies, families, family_of
from bgk_vuln_radar.normalize.cpe import parse_cpe
from bgk_vuln_radar.normalize.cve5 import parse_cve5


@pytest.mark.parametrize(
    ("vendor", "product", "expected"),
    [
        # As Rapid7 reports BGA's software (2026-10-22) ...
        ("Google LLC", "Google Chrome", ("google", "chrome", "chrome", "")),
        ("Adobe", "Adobe Acrobat Reader - Deutsch", ("adobe", "acrobat reader", "acrobat reader", "")),
        ("Python Software Foundation", "Python 2.7.12", ("python", "python 2.7.12", "python", "2.7.12")),
        ("Python Software Foundation", "Python 3.14.3 (64-bit)", ("python", "python 3.14.3", "python", "3.14.3")),
        # The vendor's name stays where a version follows it.
        (
            "Python Software Foundation",
            "Python 3.11.0 Core Interpreter (64-bit)",
            ("python", "python 3.11.0 core interpreter", "", ""),
        ),
        ("Python Software Foundation", "Python Launcher", ("python", "launcher", "", "")),
        ("Checkmk GmbH", "Checkmk Agent 2.3", ("checkmk", "agent 2.3", "agent", "2.3")),
        ("Microsoft", "MSXML", ("microsoft", "msxml", "", "")),
        ("Microsoft", ".NET Framework 4.8.1", ("microsoft", "net framework 4.8.1", "net framework", "4.8.1")),
        ("Mozilla", "Mozilla Firefox (x64 de)", ("mozilla", "firefox", "firefox", "")),
        ("Notepad++ Team", "Notepad++ (64-bit x64)", ("notepad++", "notepad++", "notepad++", "")),
        ("Zoom Video Communications, Inc.", "Zoom Workplace (64-bit)", ("zoom video", "workplace", "workplace", "")),
        ("Check Point Software Technologies Ltd.", "Check Point VPN", ("check point", "vpn", "vpn", "")),
        ("Intel Corporation", "Intel(R) Chipset Device Software", ("intel", "chipset device software", "", "")),
        ("Microsoft", "Word 365", ("microsoft", "word 365", "word", "365")),
        ("7-Zip", "7-Zip 23.01 (x64)", ("7-zip", "7-zip 23.01", "7-zip", "23.01")),
        ("Zoom", "Zoom Workplace (47909)", ("zoom", "workplace", "workplace", "")),
        ("", "Google Docs Offline", ("", "google docs offline", "google docs offline", "")),
        # ... and as CVE records name the products.
        ("Microsoft", "Microsoft .NET Framework 4.8.1", ("microsoft", "net framework 4.8.1", "net framework", "4.8.1")),
        (
            "Microsoft",
            "Microsoft 365 Apps for Enterprise",
            ("microsoft", "microsoft 365 apps for enterprise", "", ""),
        ),
        ("Apache Software Foundation", "Apache Log4j Core", ("apache", "log4j core", "log4j core", "")),
        ("n/a", "Intel(R) PROSet/Wireless WiFi software", ("", "intel proset/wireless wifi software", "", "")),
        ("google", "chrome", ("google", "chrome", "chrome", "")),
    ],
)
def test_canonical_names(vendor: str, product: str, expected: tuple[str, str, str, str]) -> None:
    name = canonical(vendor, product)
    assert (name.vendor, name.product, name.base or "", name.version_hint) == (
        expected[0],
        expected[1],
        expected[2] or expected[1],
        expected[3],
    )


def test_a_vendor_name_stays_where_nothing_but_a_version_would_remain() -> None:
    assert canonical("Python Software Foundation", "Python 2.7.12").product == "python 2.7.12"
    assert canonical("7-Zip", "7-Zip").product == "7-zip"
    assert canonical_vendor("Intel(R) Corporation") == canonical_vendor("Intel Corporation") == "intel"
    assert canonical_vendor("Unknown") == canonical_vendor("n/a") == ""


def _resolver(
    products: dict[tuple[str, str], list[tuple[str, str]]],
    rules: dict[tuple[str, str, bool], tuple[str, tuple[str, ...]]] | None = None,
    *,
    indexed: bool = True,
) -> Resolver:
    from bgk_vuln_radar.identity.resolve import _Rule

    loaded = {
        wanted: _Rule(action, tuple(split_key(k) for k in keys)) for wanted, (action, keys) in (rules or {}).items()
    }
    return Resolver({}, loaded, products, indexed=indexed)


def test_the_canonical_name_finds_the_product_under_all_its_keys() -> None:
    resolver = _resolver(
        {("adobe", "acrobat reader"): [("vp", "adobe:acrobat reader"), ("cpe", "adobe:acrobat_reader")]}
    )
    found = resolver.resolve("Adobe", "Adobe Acrobat Reader - Deutsch")
    assert found.via == "name"
    assert found.keys == (("cpe", "adobe:acrobat_reader"), ("vp", "adobe:acrobat reader"))


def test_the_name_without_its_version_is_tried_second() -> None:
    resolver = _resolver(
        {("microsoft", "net framework"): [("cpe", "microsoft:.net_framework")]}
        | {("microsoft", "net framework 4.8.1"): [("vp", "microsoft:microsoft .net framework 4.8.1")]}
    )
    assert resolver.resolve("Microsoft", ".NET Framework 4.8.1").keys == (
        ("vp", "microsoft:microsoft .net framework 4.8.1"),
    )
    other = resolver.resolve("Microsoft", ".NET Framework 4.7.2")
    assert (other.via, other.keys) == ("base", (("cpe", "microsoft:.net_framework"),))


def test_rules_come_first_and_may_ignore() -> None:
    products = {("microsoft", "edge"): [("vp", "microsoft:microsoft edge")]}
    rules = {
        ("microsoft", "edge", False): ("map", ("vp:microsoft:microsoft edge (chromium-based)",)),
        ("brother", "remotesetup", True): ("ignore", ()),
    }
    resolver = _resolver(products, rules)
    edge = resolver.resolve("Microsoft Corporation", "Microsoft Edge")
    assert (edge.via, edge.keys) == ("rule", (("vp", "microsoft:microsoft edge (chromium-based)"),))
    ignored = resolver.resolve("Brother Industries, Ltd.", "RemoteSetup 2700W")
    assert (ignored.via, ignored.keys) == ("ignored", ())


def test_aliases_compare_the_version_in_the_name_where_the_installer_counts_otherwise() -> None:
    python = _resolver({}).resolve("Python Software Foundation", "Python 3.14.3 (64-bit)")
    assert (python.via, python.version) == ("alias", "3.14.3")
    assert ("vp", "python software foundation:cpython") in python.keys
    # Office from Microsoft 365 on Windows is Microsoft 365 Apps, not Microsoft's office_365 (Office for Mac).
    office = _resolver({("microsoft", "office 365"): [("cpe", "microsoft:office_365")]}).resolve(
        "Microsoft", "Office 365"
    )
    assert office.via == "alias" and ("cpe", "microsoft:365_apps") in office.keys
    assert ("cpe", "microsoft:office_365") not in office.keys


def test_edge_is_chromiums_under_all_its_names() -> None:
    """Rapid7's "Edge" is Chromium's; by the name alone it met only EdgeHTML's CVEs (NVD's edge)."""
    edge = _resolver({("microsoft", "edge"): [("cpe", "microsoft:edge")]}).resolve("Microsoft", "Edge")
    assert edge.via == "alias"
    assert {("vp", "microsoft:microsoft edge (chromium-based)"), ("cpe", "microsoft:edge_chromium")} <= set(edge.keys)
    assert ("cpe", "microsoft:edge") not in edge.keys


def test_parts_of_pythons_installer() -> None:
    resolver = _resolver({})
    core = resolver.resolve("Python Software Foundation", "Python 3.11.0 Core Interpreter (64-bit)")
    assert (core.via, core.version) == ("alias", "3.11.0")
    assert ("vp", "python software foundation:cpython") in core.keys
    for part in ("pip Bootstrap", "Standard Library", "Tcl/Tk Support", "Add to Path", "Test Suite"):
        found = resolver.resolve("Python Software Foundation", f"Python 3.11.0 {part} (64-bit)")
        assert (found.via, found.keys) == ("excluded", ()), part
    assert resolver.resolve("Python Software Foundation", "Python Launcher").via == "excluded"
    # A site's rule still comes first.
    ruled = _resolver({}, {("python", "launcher", False): ("map", ("vp:python:cpython",))})
    assert ruled.resolve("Python Software Foundation", "Python Launcher").via == "rule"
    msxml = resolver.resolve("Microsoft", "MSXML")
    assert (msxml.via, msxml.keys) == ("alias", (("vp", "microsoft:xml core services"),))


def test_a_rule_may_watch_for_a_product_name() -> None:
    """Citrix's WEM agent: no CVE record names Workspace Environment Management yet (2026-10-26)."""
    wem = "name:citrix:workspace environment management"
    assert watch_key("Citrix", "Citrix Workspace Environment Management") == wem
    assert watch_key("", "Workspace Environment Management") is None  # a name alone says too little
    rules = {("citrix", "workspace environment management agent", False): ("map", (wem,))}
    agent = ("Citrix Systems, Inc.", "Citrix Workspace Environment Management Agent")
    waiting = _resolver({}, rules).resolve(*agent)
    assert (waiting.via, waiting.keys) == ("rule", ())  # off the review list, no findings yet
    named = {("citrix", "workspace environment management"): [("vp", "citrix:citrix workspace environment management")]}
    assert _resolver(named, rules).resolve(*agent).keys == (("vp", "citrix:citrix workspace environment management"),)


def test_names_without_a_vendor_are_never_resolved_by_themselves() -> None:
    resolver = _resolver({("", "google docs offline"): [("vp", ":google docs offline")]})
    found = resolver.resolve("", "Google Docs Offline")
    assert (found.via, found.keys) == ("", ())


def test_before_the_product_index_exists_the_plain_key_is_used() -> None:
    found = _resolver({}, indexed=False).resolve("Google LLC", "Google Chrome")
    assert (found.via, found.keys) == ("key", (("vp", "google:google chrome"),))
    assert _resolver({}).resolve("Google LLC", "Google Chrome").keys == ()


def test_cpe_target_software() -> None:
    mac = parse_cpe("cpe:2.3:a:microsoft:office_365:*:*:*:*:*:macos:*:*")
    assert mac is not None and (mac.key, mac.target_sw) == ("microsoft:office_365", "macos")
    old = parse_cpe("cpe:/a:zoom:meetings:5.0::~~~android~~")
    assert old is not None and old.target_sw == "android"
    plain = parse_cpe("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*")
    assert plain is not None and plain.target_sw == "*"


def _record(*criteria: tuple[str, str]) -> dict[str, object]:
    matches = [
        {"vulnerable": True, "criteria": cpe, "versionStartIncluding": "1.0.0", "versionEndExcluding": fixed}
        for cpe, fixed in criteria
    ]
    return {
        "dataType": "CVE_RECORD",
        "cveMetadata": {"cveId": "CVE-2026-0001", "state": "PUBLISHED"},
        "containers": {
            "cna": {
                "descriptions": [{"lang": "en", "value": "x"}],
                "affected": [],
                "cpeApplicability": [{"nodes": [{"operator": "OR", "cpeMatch": matches}]}],
            }
        },
    }


def test_cpe_rows_keep_their_target_software_apart() -> None:
    parsed = parse_cve5(
        _record(
            ("cpe:2.3:a:microsoft:office_365:*:*:*:*:*:macos:*:*", "16.114.26101123"),
            ("cpe:2.3:a:zoom:workplace:*:*:*:*:*:windows:*:*", "6.5.1"),
            ("cpe:2.3:a:zoom:workplace:*:*:*:*:*:macos:*:*", "6.5.3"),
            ("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "141.0.7390.54"),
        )
    )
    rows = {(row["key"], tuple(row["platforms"])): row["ranges"][0]["fixed"] for row in parsed.affected}
    assert rows == {
        ("microsoft:office_365", ("macos",)): "16.114.26101123",
        ("zoom:workplace", ("windows",)): "6.5.1",
        ("zoom:workplace", ("macos",)): "6.5.3",
        ("google:chrome", ()): "141.0.7390.54",
    }


def test_office_for_mac_builds_mark_the_statement_as_macos() -> None:
    record = _record()
    record["containers"]["cna"]["cpeApplicability"] = []  # type: ignore[index]
    record["containers"]["cna"]["affected"] = [  # type: ignore[index]
        {
            "vendor": "Microsoft",
            "product": "Microsoft OneNote",
            "versions": [{"version": "16.0.0", "lessThan": "16.96.25041326", "status": "affected"}],
        },
        {
            "vendor": "Microsoft",
            "product": "Microsoft Office LTSC 2021",
            "versions": [{"version": "16.0.1", "lessThan": "16.0.14334.20974", "status": "affected"}],
            "platforms": ["x64-based Systems"],
        },
    ]
    rows = {row["product"]: row["platforms"] for row in parse_cve5(record).affected}
    assert rows == {"Microsoft OneNote": ["macOS"], "Microsoft Office LTSC 2021": ["x64-based Systems"]}


@pytest.mark.parametrize(
    ("platforms", "expected"),
    [
        (("macos",), {"macos"}),
        (("Windows", "MacOS", "Linux"), {"windows", "macos", "linux"}),
        (("x64-based Systems", "32-bit Systems"), set()),
        (("Windows 10 Version 1809 for x64-based Systems",), {"windows"}),
        (("iphone_os", "iPadOS"), {"ios"}),
        (("Linux(R580)",), {"linux"}),
        (("Cisco IOS XE",), set()),
        (("all", "Unknown", "Snapdragon Mobile"), set()),
    ],
)
def test_systems_named_by_statements(platforms: tuple[str, ...], expected: set[str]) -> None:
    assert families(*platforms) == expected


def test_a_statement_about_other_systems_does_not_apply() -> None:
    windows = family_of("Microsoft Windows 11 Enterprise")
    assert windows == "windows"
    assert not applies(frozenset({"macos"}), windows)
    assert applies(frozenset({"windows", "macos"}), windows)
    assert applies(frozenset(), windows)
    assert applies(frozenset({"macos"}), family_of("VMware ESXi 8.0"))  # system not known


def test_the_vendor_of_a_vendorless_record_comes_from_its_product() -> None:
    name = vendor_from_product(canonical("n/a", "Intel(R) PROSet/Wireless WiFi software"), {"intel", "dell"})
    assert (name.vendor, name.product) == ("intel", "proset/wireless wifi software")
    unknown = vendor_from_product(canonical("n/a", "Acme Widget"), {"intel"})
    assert unknown.vendor == ""

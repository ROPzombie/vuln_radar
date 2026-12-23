"""Mail: what the digest and the P1 mails say, when the digest is due, and talking to the relay."""

from __future__ import annotations

import dataclasses
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from jinja2 import TemplateError

from bgk_vuln_radar.notify import mail
from bgk_vuln_radar.notify import report as reports
from bgk_vuln_radar.notify.recipients import Recipient, Scope
from bgk_vuln_radar.notify.report import Item, Report, render_alert, render_digest
from bgk_vuln_radar.notify.send import first_since, is_digest_hour
from fake_smtp import FakeRelay

from conftest import make_settings

SCOPE = Scope(uuid.uuid4(), "bga", "BGA", digest=(Recipient("it@example.org"),))
UNTIL = datetime(2026, 10, 27, 6, 0, tzinfo=UTC)  # Tuesday, 07:00 in Berlin
CHROME = Item(
    finding_id=uuid.UUID("01a178b4-828b-73ca-b6c0-70479cdeaec2"),
    vuln_id="CVE-2026-1234",
    title='V8 type confusion <script>alert("x")</script>',
    vendor="Google",
    product="Google Chrome",
    version="120.0.6099.62",
    platform="Microsoft Windows 11",
    priority="P1",
    reason="in CISA KEV",
    kind="raised",
    previous="P3",
)
KERNEL = uuid.UUID("01a17c2e-5b1d-7f00-8000-000000000001")


def kernel_cve(
    n: int, priority: str, fixed: str = "0:5.15.0-312.187.5.el9uek", advisory: str = "ELSA-2026-90001"
) -> Item:
    """A finding of an Oracle kernel update: one advisory, many CVEs on one software entry."""
    return Item(
        finding_id=uuid.UUID(int=n),
        vuln_id=f"CVE-2026-2300{n}",
        title=f"Linux kernel flaw {n}",
        vendor="Linux",
        product="kernel-uek",
        version="5.15.0-209.161.7.el9uek",
        platform="Oracle Linux 9.6",
        priority=priority,
        reason="in CISA KEV" if priority == "P1" else "public exploit (Metasploit)",
        kind="new",
        software_id=KERNEL,
        fixed=fixed,
        scheme="rpm",
        advisory=advisory,
    )


def report(*items: Item, **counts: int) -> Report:
    found = {p: sum(1 for i in items if i.priority == p) for p in ("P1", "P2")} | counts
    return Report(SCOPE, datetime(2026, 10, 26, 6, 0, tzinfo=UTC), UNTIL, list(items), found)


def test_the_digest_lists_p1_and_p2_and_counts_the_rest() -> None:
    words = render_digest(report(CHROME, P3=4, P4=12, resolved=7), "https://vr.example.org")
    assert words.subject == "Vulnerability radar BGA: 1 P1 (Tue 27.10.2026)"
    assert (
        "P1 Critical Priority / Immediate Action\n"
        "- Google Chrome 120.0.6099.62 (Microsoft Windows 11)\n"
        "  CVE-2026-1234 · in CISA KEV · raised from P3\n"
        "  V8 type confusion"
    ) in words.text
    assert "https://vr.example.org/findings?site=bga&finding=01a178b4-828b-73ca-b6c0-70479cdeaec2" in words.text
    # The radar shows the news since the digest's start; one finding, itself.
    assert (
        "Also new: 4 P3, 12 P4: https://vr.example.org/findings?site=bga&since=2026-10-26T06%3A00%3A00Z\n" in words.text
    )
    assert "Resolved meanwhile: 7." in words.text
    assert "News from Mon 26.10.2026, 07:00 to Tue 27.10.2026, 07:00 (German time)." in words.text


def test_titles_from_the_vulnerability_data_are_escaped_in_html() -> None:
    page = render_digest(report(CHROME), "https://vr.example.org").html
    assert "<script>" not in page
    assert "&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;" in page


def test_what_the_wording_inserts_is_escaped_in_html_too() -> None:
    """A fixed version comes from a feed like a title does, and reaches the mail through a macro of the
    wording ("update to …"). Jinja2 takes what a macro returns for safe: until 2026-11-27 it was not escaped."""
    crafted = kernel_cve(1, "P1", fixed='5.15<a href="https://evil.example">here</a>')
    for language in ("en", "de"):
        mail = render_digest(report(crafted), "https://vr.example.org", language)
        assert "evil.example" in mail.text  # the text part says what the record says
        assert '<a href="https://evil.example">' not in mail.html
        assert "5.15&lt;a href=&#34;https://evil.example&#34;&gt;here&lt;/a&gt;" in mail.html
    # The radar's own markup and wording are untouched by it.
    page = render_digest(report(CHROME), "https://vr.example.org", "de").html
    assert '<a href="https://vr.example.org/' in page and "Kritische Priorität / Sofortige Maßnahme" in page


def test_a_digest_of_counts_only_names_them_in_the_subject() -> None:
    assert render_digest(report(P4=3), "https://vr.example.org").subject.startswith("Vulnerability radar BGA: 3 new")


def test_p1_mails() -> None:
    one = render_alert(report(CHROME), "https://vr.example.org")
    assert one.subject == "P1 in BGA: CVE-2026-1234 in Google Chrome"
    assert "The next digest lists them too." in one.text
    two = render_alert(report(CHROME, kernel_cve(1, "P1")), "https://vr.example.org")
    assert two.subject == "P1 in BGA: 2 findings"
    same = render_alert(report(kernel_cve(1, "P1"), kernel_cve(2, "P1"), kernel_cve(3, "P1")), "https://x")
    assert same.subject == "P1 in BGA: 3 vulnerabilities in kernel-uek"
    team = Scope(SCOPE.site_id, "bga", "BGA", uuid.uuid4(), "Windows clients")
    assert render_alert(Report(team, None, UNTIL, [CHROME], {"P1": 1}), "https://x").subject.startswith(
        "P1 in BGA / Windows clients:"
    )


def test_the_findings_of_one_software_entry_are_one_entry() -> None:
    """With the version an update brings, the advisory that names it, and the first five CVEs."""
    kernel = [kernel_cve(1, "P1"), kernel_cve(2, "P1"), *(kernel_cve(n, "P2") for n in range(3, 8))]
    older = kernel_cve(8, "P2", fixed="0:5.15.0-310.184.2.el9uek", advisory="ELSA-2026-80001")
    words = render_digest(report(CHROME, older, *kernel), "https://vr.example.org")
    text = words.text
    assert text.count("kernel-uek") == 1
    assert (
        "P1 Critical Priority / Immediate Action\n"
        "- kernel-uek 5.15.0-209.161.7.el9uek (Oracle Linux 9.6)\n"
        "  8 vulnerabilities (2 P1, 6 P2) · update to 5.15.0-312.187.5.el9uek (ELSA-2026-90001)\n"  # no epoch 0
        "  CVE-2026-23001 · in CISA KEV · new\n"
        "  CVE-2026-23002 · in CISA KEV · new\n"
        "  CVE-2026-23003 · public exploit (Metasploit) · new\n"
    ) in text
    assert (
        "  and 3 more\n"
        "  https://vr.example.org/findings?site=bga&software=01a17c2e-5b1d-7f00-8000-000000000001"
        "&since=2026-10-26T06%3A00%3A00Z\n"
    ) in text
    # The entry with the most P1 first; Chrome's own entry after it.
    assert text.index("kernel-uek") < text.index("Google Chrome")
    assert "https://vr.example.org/findings?site=bga&amp;software=01a17c2e-5b1d-7f00-8000-000000000001" in words.html
    assert "8 vulnerabilities (2 P1, 6 P2) · update to 5.15.0-312.187.5.el9uek (ELSA-2026-90001)" in words.html


def test_no_fix_yet_where_the_distribution_has_none() -> None:
    def openjdk(n: int, **change: object) -> Item:
        jdk = dataclasses.replace(kernel_cve(n, "P2"), product="openjdk-17-jre", platform="Ubuntu Linux 24.04")
        unfixed: dict[str, object] = {"software_id": uuid.UUID(int=17), "fixed": None, "advisory": "", "unfixed": True}
        return dataclasses.replace(jdk, **(unfixed | change))  # type: ignore[arg-type]

    english = render_digest(report(openjdk(1), openjdk(2)), "https://x").text
    assert "  2 vulnerabilities · no fix yet\n" in english
    german = render_digest(report(openjdk(1), openjdk(2)), "https://x", "de").text
    assert "  2 Verwundbarkeiten · noch kein Fix\n" in german
    # Not where only some lack one, nor where no distribution says so.
    assert "no fix" not in render_digest(report(openjdk(1), openjdk(2, unfixed=False)), "https://x").text


def mariadb(package: str, n: int, priority: str, software: int) -> Item:
    """A finding of Oracle's MySQL CVEs, which Ubuntu names on each of MariaDB's binary packages."""
    return Item(
        finding_id=uuid.UUID(int=1000 + 10 * software + n),
        vuln_id=f"CVE-2026-4100{n}",
        title=f"MySQL flaw {n}",
        vendor="Ubuntu",
        product=package,
        version="1:10.11.13-0ubuntu0.24.04.1",
        platform="Ubuntu Linux 24.04",
        priority=priority,
        reason="CVSS 9.8",
        kind="new",
        software_id=uuid.UUID(int=software),
        unfixed=True,
        source="ubuntu:24.04/src:mariadb",
    )


def test_the_packages_of_an_ubuntu_source_package_are_one_entry(tmp_path: Path) -> None:
    """One line per CVE, by its most urgent finding (the server is internet-facing: P1)."""
    common = [mariadb("mariadb-common", n, "P2", 1) for n in (1, 2)]
    server = [mariadb("mariadb-server", 1, "P1", 2), mariadb("mariadb-server", 2, "P2", 2)]
    words = render_digest(report(*common, *server), "https://x")
    assert words.text.count("mariadb 1:10.11") == 1
    assert (
        "- mariadb 1:10.11.13-0ubuntu0.24.04.1 (Ubuntu Linux 24.04) · 2 packages\n"
        "  2 vulnerabilities (1 P1, 1 P2) · no fix yet\n"
        "  CVE-2026-41001 · CVSS 9.8 · new\n"
        "  CVE-2026-41002 · CVSS 9.8 · new\n"
        "  https://x/findings?site=bga&source=ubuntu%3A24.04%2Fsrc%3Amariadb&since=2026-10-26T06%3A00%3A00Z\n"
    ) in words.text
    assert "mariadb 1:10.11.13-0ubuntu0.24.04.1 (Ubuntu Linux 24.04)</a></b> · 2 packages" in words.html
    assert "(Ubuntu Linux 24.04) · 2 Pakete\n" in render_digest(report(*common, *server), "https://x", "de").text
    # One package alone is its own entry, as before.
    alone = render_digest(report(*common), "https://x").text
    assert "- mariadb-common 1:10.11.13-0ubuntu0.24.04.1 (Ubuntu Linux 24.04)\n" in alone
    assert "software=00000000-0000-0000-0000-000000000001" in alone
    # A copy of the words made before has no word for packages: the entry goes without it.
    changed("words.en.j2", "{% macro packages(n) %}{{ n }} packages{% endmacro %}", "", tmp_path)
    copied = render_digest(report(*common, *server), "https://x", "en", tmp_path).text
    assert "- mariadb 1:10.11.13-0ubuntu0.24.04.1 (Ubuntu Linux 24.04)\n" in copied


def chrome(software: int, n: int, version: str, platform: str = "Microsoft Windows 11", **change: object) -> Item:
    """A finding of one of Chrome's CVEs on one of its software entries: there is one per version and platform."""
    found = dataclasses.replace(
        CHROME,
        finding_id=uuid.UUID(int=2000 + 10 * software + n),
        vuln_id=f"CVE-2026-1481{n}",
        version=version,
        platform=platform,
        priority="P2",
        reason="CVSS 8.8",
        kind="new",
        previous=None,
        software_id=uuid.UUID(int=200 + software),
        fixed="159.0.8154.58",
    )
    return dataclasses.replace(found, **change)  # type: ignore[arg-type]


def test_the_software_entries_of_one_product_are_one_entry(tmp_path: Path) -> None:
    """Those the same update settles: one line per CVE, by its most urgent finding (one entry is exposed: P1)."""
    old = [chrome(1, n, "152.0.7977.76", "Microsoft Windows 10") for n in (1, 2, 3)]
    newer = [chrome(2, n, "158.0.8127.109") for n in (2, 3)]
    exposed = chrome(3, 3, "158.0.8127.109", "Microsoft Windows Server 2022", priority="P1", reason="in CISA KEV")
    words = render_digest(report(*old, *newer, exposed), "https://x")
    assert (
        "P1 Critical Priority / Immediate Action\n"
        "- Google Chrome · 3 software entries, 2 versions\n"
        "  3 vulnerabilities (1 P1, 2 P2) · update to 159.0.8154.58\n"
        "  CVE-2026-14813 · in CISA KEV · new\n"
        "  CVE-2026-14811 · CVSS 8.8 · new\n"
        "  CVE-2026-14812 · CVSS 8.8 · new\n"
        "  https://x/findings?site=bga&q=Google+Chrome&since=2026-10-26T06%3A00%3A00Z\n"
    ) in words.text
    assert words.text.count("- Google Chrome") == 1
    assert words.subject.startswith("Vulnerability radar BGA: 1 P1, 5 P2")  # the totals count findings
    assert '<a href="https://x/findings?site=bga&amp;q=Google+Chrome&amp;since=' in words.html
    assert "Google Chrome</a></b> · 3 software entries, 2 versions" in words.html
    german = render_digest(report(*old, *newer, exposed), "https://x", "de").text
    assert "- Google Chrome · 3 Softwareeinträge, 2 Versionen\n  3 Verwundbarkeiten (1 P1, 2 P2)" in german
    # What the entries share stays in the name: the version, or the platform.
    assert "- Google Chrome 158.0.8127.109 · 2 software entries\n" in render_digest(report(*newer, exposed), "x").text
    both = render_digest(report(*newer, chrome(4, 2, "157.0.8100.7")), "https://x").text
    assert "- Google Chrome (Microsoft Windows 11) · 2 software entries, 2 versions\n" in both
    # The radar's page gets them one by one, as before.
    assert [news.covers for news in reports.by_software([*old, *newer, exposed])] == [1, 1, 1]
    # A copy of the words made before has no word for them: the entry goes without it.
    changed("words.en.j2", "{% macro software_entries(n, versions) %}", "{% macro unused(n, versions) %}", tmp_path)
    assert (
        "- Google Chrome\n  3 vulnerabilities" in render_digest(report(*old, *newer, exposed), "x", "en", tmp_path).text
    )


def test_entries_of_one_product_that_differ_in_their_update_stay_apart() -> None:
    """And those of another vendor's product of that name. An Ubuntu package alone in its source package, on
    two releases, is one product, not one source package."""
    old = [chrome(1, n, "152.0.7977.76") for n in (1, 2)]
    updated = chrome(2, 4, "159.0.8154.58", fixed="160.0.8201.5")
    other = [dataclasses.replace(item, vendor="Example", software_id=uuid.UUID(int=299)) for item in old]
    text = render_digest(report(*old, updated, *other), "https://x").text
    assert text.count("- Google Chrome 152.0.7977.76 (Microsoft Windows 11)\n") == 2
    assert "- Google Chrome 159.0.8154.58 (Microsoft Windows 11)\n  CVE-2026-14814 · CVSS 8.8 · new" in text
    assert "software entries" not in text
    noble = [mariadb("mariadb-common", n, "P2", 1) for n in (1, 2)]
    jammy = [
        dataclasses.replace(
            item,
            finding_id=uuid.UUID(int=3000 + n),
            software_id=uuid.UUID(int=3),
            version="1:10.6.22-0ubuntu0.22.04.1",
            platform="Ubuntu Linux 22.04",
            source="ubuntu:22.04/src:mariadb",
        )
        for n, item in enumerate(noble)
    ]
    packages = render_digest(report(*noble, *jammy), "https://x").text
    assert (
        "- mariadb-common · 2 software entries, 2 versions\n"
        "  2 vulnerabilities · no fix yet\n"
        "  CVE-2026-41001 · CVSS 9.8 · new\n"
        "  CVE-2026-41002 · CVSS 9.8 · new\n"
        "  https://x/findings?site=bga&q=mariadb-common&since="
    ) in packages
    # The binary packages of a source package stay its entry, beside one of the same product elsewhere.
    server = [mariadb("mariadb-server", n, "P2", 2) for n in (1, 2)]
    grouped = render_digest(report(*noble, *server, *jammy), "https://x").text
    assert "- mariadb 1:10.11.13-0ubuntu0.24.04.1 (Ubuntu Linux 24.04) · 2 packages\n" in grouped
    assert "- mariadb-common 1:10.6.22-0ubuntu0.22.04.1 (Ubuntu Linux 22.04)\n" in grouped


def test_a_p1_mail_about_one_product_names_it_and_its_vulnerabilities() -> None:
    """The subject counts vulnerabilities, not the findings on each of the product's entries."""
    first = [chrome(software, 1, f"15{software}.0.1.2", priority="P1") for software in (1, 2, 3)]
    one = render_alert(Report(SCOPE, None, UNTIL, first, {"P1": 3}), "https://x")
    assert one.subject == "P1 in BGA: CVE-2026-14811 in Google Chrome"
    assert "- Google Chrome (Microsoft Windows 11) · 3 software entries, 3 versions\n  CVE-2026-14811 · " in one.text
    assert "\n  https://x/findings?site=bga&q=Google+Chrome\n" in one.text
    second = [chrome(software, 2, f"15{software}.0.1.2", priority="P1") for software in (1, 2, 3)]
    two = render_alert(Report(SCOPE, None, UNTIL, [*first, *second], {"P1": 6}), "https://x")
    assert two.subject == "P1 in BGA: 2 vulnerabilities in Google Chrome"


def test_the_limit_of_a_mail_counts_the_entries_it_lists(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reports, "MAX_SOFTWARE", 1)
    browsers = [chrome(software, n, f"15{software}.0.1.2") for software in range(1, 9) for n in (1, 2)]
    text = render_digest(report(*browsers, kernel_cve(1, "P2")), "https://x").text
    assert "- Google Chrome (Microsoft Windows 11) · 8 software entries, 8 versions\n" in text
    assert "1 more software entry in the radar: https://x/findings?site=bga" in text


def test_the_links_of_a_p1_mail_show_the_news_since_its_first() -> None:
    first, later = datetime(2026, 10, 27, 9, 15, 30, 123456, tzinfo=UTC), datetime(2026, 10, 27, 9, 20, tzinfo=UTC)
    news = [dataclasses.replace(kernel_cve(n, "P1"), at=at) for n, at in ((1, later), (2, first))]
    text = render_alert(Report(SCOPE, None, UNTIL, news, {"P1": 2}), "https://x").text
    assert (
        "https://x/findings?site=bga&software=01a17c2e-5b1d-7f00-8000-000000000001&since=2026-10-27T09%3A15%3A30Z"
        in text
    )


def test_software_entries_beyond_the_limit_are_left_to_the_radar(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reports, "MAX_SOFTWARE", 1)
    exploit = dataclasses.replace(CHROME, finding_id=uuid.uuid4(), product="Firefox", priority="P2", software_id=None)
    text = render_digest(report(CHROME, exploit, kernel_cve(1, "P2"), kernel_cve(2, "P2")), "https://x").text
    assert "1 more software entry in the radar: https://x/findings?site=bga" in text
    assert "kernel-uek" in text and "Firefox" not in text  # the larger entry is listed


@pytest.mark.parametrize(
    ("when", "due"),
    [
        (datetime(2026, 7, 6, 5, 0, tzinfo=UTC), True),  # summer: 05:00 UTC is 07:00
        (datetime(2026, 7, 6, 6, 0, tzinfo=UTC), False),
        (datetime(2026, 11, 2, 6, 0, tzinfo=UTC), True),  # winter: 06:00 UTC is 07:00
        (datetime(2026, 11, 2, 5, 0, tzinfo=UTC), False),
    ],
)
def test_the_digest_goes_out_at_seven_in_berlin(when: datetime, due: bool) -> None:
    assert is_digest_hour(int(when.timestamp())) is due


def test_a_first_digest_on_monday_covers_the_weekend() -> None:
    monday = datetime(2026, 11, 2, 6, 0, tzinfo=UTC)
    assert (monday - first_since(monday)).days == 3
    assert (UNTIL - first_since(UNTIL)).days == 1


def test_a_message_per_recipient_with_text_and_html() -> None:
    message = mail.message(
        render_digest(report(CHROME), "https://x"), sender="Radar <radar@example.org>", to="it@example.org"
    )
    assert (message["To"], message["From"], message["Auto-Submitted"]) == (
        "it@example.org",
        "Radar <radar@example.org>",
        "auto-generated",
    )
    assert message["Message-ID"].endswith("@example.org>")
    assert [part.get_content_type() for part in message.iter_parts()] == ["text/plain", "text/html"]


def test_without_relay_or_sender_nothing_is_sent() -> None:
    assert mail.ready(make_settings()) == "no SMTP relay is configured (RADAR_SMTP_HOST)"
    assert mail.ready(make_settings(smtp_host="relay.test")) == "no sender address is configured (RADAR_MAIL_FROM)"
    with pytest.raises(mail.MailNotConfigured):
        mail.deliver(make_settings(), [])


def test_starttls_login_and_a_refused_recipient(monkeypatch: pytest.MonkeyPatch) -> None:
    relay = FakeRelay()
    relay.refuse = {"gone@example.org"}
    monkeypatch.setattr(mail.smtplib, "SMTP", relay.client())
    settings = make_settings(
        smtp_host="relay.test", mail_from="radar@example.org", smtp_username="svc-radar", smtp_password="secret"
    )
    words = render_digest(report(CHROME), "https://x")
    messages = [mail.message(words, sender="radar@example.org", to=to) for to in ("it@example.org", "gone@example.org")]
    outcomes = mail.deliver(settings, messages)
    assert [(o.recipient, o.error is None) for o in outcomes] == [("it@example.org", True), ("gone@example.org", False)]
    assert relay.steps[:3] == [("connect", "relay.test", 25), ("starttls", True), ("login", "svc-radar", True)]
    assert relay.to() == ["it@example.org"]


def test_an_empty_ca_bundle_means_the_systems(tmp_path: Path) -> None:
    empty = tmp_path / "smtp_ca"
    empty.write_text("")
    context = mail._tls_context(make_settings(smtp_host="relay.test", smtp_ca_file=str(empty)))
    assert context.verify_mode.name == "CERT_REQUIRED" and context.check_hostname


def test_the_digest_in_german() -> None:
    exploit = Item(
        finding_id=uuid.UUID(int=99),
        vuln_id="CVE-2022-42889",
        title="Apache Commons Text prior to 1.10.0 allows RCE",
        vendor="Apache",
        product="Apache Commons Text",
        version="1.9",
        platform="Microsoft Windows 11",
        priority="P2",
        reason="public exploit (Metasploit); internet-facing, attackable over the network",
        kind="new",
    )
    words = render_digest(report(CHROME, exploit, P3=4, resolved=2), "https://vr.example.org", "de")
    assert words.subject == "Verwundbarkeitsradar BGA: 1 P1, 1 P2 (Di 27.10.2026)"
    assert "Neuigkeiten von Mo 26.10.2026, 07:00 bis Di 27.10.2026, 07:00." in words.text
    assert "P1 Kritische Priorität / Sofortige Maßnahme\n- Google Chrome 120.0.6099.62" in words.text
    assert "P2 Hohe Priorität\n- Apache Commons Text 1.9" in words.text
    assert "  CVE-2026-1234 · in CISA KEV · hochgestuft von P3" in words.text
    assert (
        "  CVE-2022-42889 · öffentlicher Exploit (Metasploit); aus dem Internet erreichbar, über das Netz angreifbar"
        " · neu"
    ) in words.text
    assert "Außerdem neu: 4 P3: https://vr.example.org/findings?site=bga" in words.text
    assert "Inzwischen erledigt: 2." in words.text
    assert "Sie erhalten diese Mail" in words.text
    assert '<html lang="de">' in words.html and "im Radar" in words.html
    # The CVE's own text stays as the vulnerability data has it.
    assert "Apache Commons Text prior to 1.10.0 allows RCE" in words.text


def test_p1_mail_in_german() -> None:
    words = render_alert(report(CHROME, kernel_cve(1, "P1")), "https://x", "de")
    assert words.subject == "P1 in BGA: 2 Befunde"
    same = render_alert(report(kernel_cve(1, "P1"), kernel_cve(2, "P1")), "https://x", "de")
    assert same.subject == "P1 in BGA: 2 Verwundbarkeiten in kernel-uek"
    assert words.text.startswith("Neue P1-Befunde in BGA\nSofortige Maßnahme:")
    assert "ausgenutzten Verwundbarkeiten" in words.text


@pytest.mark.parametrize(
    ("english", "german"),
    [
        ("exploited (CISA SSVC)", "ausgenutzt (CISA SSVC)"),
        ("EPSS 12%", "EPSS 12 %"),
        (
            "public proof of concept, automatable (CISA SSVC)",
            "öffentlicher Proof of Concept, automatisierbar (CISA SSVC)",
        ),
        ("no CVSS score yet", "noch kein CVSS-Wert"),
        ("CVSS 9.8; dmz, attackable over the network", "CVSS 9.8; in der DMZ, über das Netz angreifbar"),
        ("Rapid7 emergent threat response", "Rapid7 Emergent Threat Response"),
    ],
)
def test_reasons_in_german(english: str, german: str) -> None:
    item = Item(**{**{f.name: getattr(CHROME, f.name) for f in dataclasses.fields(Item)}, "reason": english})
    assert f"  CVE-2026-1234 · {german} · hochgestuft von P3" in render_digest(report(item), "https://x", "de").text
    assert f"  CVE-2026-1234 · {english} · raised from P3" in render_digest(report(item), "https://x", "en").text


BUILT_IN = Path(__file__).parents[2] / "src/bgk_vuln_radar/notify/templates"


def changed(name: str, old: str, new: str, folder: Path) -> None:
    """A copy of one of the radar's templates in ``folder``, with ``old`` replaced by ``new``."""
    (folder / name).write_text((BUILT_IN / name).read_text(encoding="utf-8").replace(old, new), encoding="utf-8")


def test_a_changed_template_in_the_mail_templates_folder_comes_first(tmp_path: Path) -> None:
    changed("words.de.j2", "Inzwischen erledigt", "Mittlerweile behoben", tmp_path)
    assert "Mittlerweile behoben: 2." in render_digest(report(CHROME, resolved=2), "https://x", "de", tmp_path).text
    # The radar's own templates for everything not in the folder, and without a folder.
    assert "Resolved meanwhile: 2." in render_digest(report(CHROME, resolved=2), "https://x", "en", tmp_path).text
    assert "Inzwischen erledigt: 2." in render_digest(report(CHROME, resolved=2), "https://x", "de").text
    # A file put into the folder later counts from the next mail on, without a restart.
    changed("words.en.j2", "Resolved meanwhile", "Fixed meanwhile", tmp_path)
    assert "Fixed meanwhile: 2." in render_digest(report(CHROME, resolved=2), "https://x", "en", tmp_path).text


def test_a_copy_made_before_the_software_entries_still_lists_the_findings(tmp_path: Path) -> None:
    (tmp_path / "digest.txt.j2").write_text(
        "{% for priority, findings in groups %}{{ priority }} ({{ findings | length }})\n"
        "{% for finding in findings %}- {{ finding.vuln_id }} · {{ finding.software }}\n{% endfor %}{% endfor %}"
    )
    text = render_digest(report(CHROME), "https://x", "en", tmp_path).text
    assert text == "P1 (1)\n- CVE-2026-1234 · Google Chrome 120.0.6099.62 (Microsoft Windows 11)\n"


def test_a_broken_template_is_an_error_not_a_gap(tmp_path: Path) -> None:
    (tmp_path / "digest.txt.j2").write_text('{% import "words." ~ language ~ ".j2" as w %}{{ w.no_such_word }}')
    with pytest.raises(TemplateError):
        render_digest(report(CHROME), "https://x", "en", tmp_path)

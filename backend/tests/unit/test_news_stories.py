"""Which headlines tell one story: names, uncommon terms, phrases, household names (news/stories.py)."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, date, datetime, timedelta

from bgk_vuln_radar.news.stories import Headline, Vocabulary, is_advert, label, link, names, read_title, stories, words

DAY = date(2026, 11, 1)
NOW = datetime(2026, 11, 12, 12, tzinfo=UTC)


def vocabulary(extra: Iterable[tuple[str, int]] = ()) -> Vocabulary:
    """Twelve days of ten ordinary headlines each, and the headlines of a test with their day (0 to 11)."""
    titles = [
        (f"Microsoft closes hole number{n} in Windows and Google Chrome", DAY + timedelta(days=day))
        for day in range(12)
        for n in range(10)
    ]
    return Vocabulary([*titles, *((title, DAY + timedelta(days=day)) for title, day in extra)])


def told(*titles: str | tuple[str, float]) -> list[Headline[int]]:
    """Headlines of today, or ``(title, hours ago)``."""
    found = []
    for key, entry in enumerate(titles):
        title, hours = entry if isinstance(entry, tuple) else (entry, 0.0)
        found.append(Headline(key, f"site{key}", title, NOW - timedelta(hours=hours)))
    return found


def linked(known: Vocabulary, *titles: str | tuple[str, float]) -> bool:
    return bool(link(told(*titles), known))


def test_a_headline_is_read_into_its_terms() -> None:
    read = read_title("1Password's Check-Point-Server: Hackers steal $44B from the CIA and 22 users")
    # No possessive, hyphens separate; no stop words ("hackers", "server"), numbers or amounts.
    assert list(read) == ["1password", "check", "point", "cia"]
    assert read["1password"] == ("1Password", True)  # a digit among letters
    assert read["cia"] == ("CIA", True)  # capitals
    assert read["check"] == ("Check", False)
    assert read_title("CrowdStrike kauft Zscaler")["crowdstrike"] == ("CrowdStrike", True)  # a capital inside
    assert read_title("EVERY WORD SHOUTS ZETAWARE")["zetaware"][1] is False  # a headline all in capitals
    assert words("Check Point ZoneAlarm 15.8") == {"check", "point", "zonealarm", "15", "8"}
    assert is_advert("Anzeige: Microsoft 365 absichern") and not is_advert("Microsoft 365: Anzeige erstattet")


def test_what_the_headlines_used_often_is_common() -> None:
    known = vocabulary([("Zetaware9 hacked", 11), ("Zscaler buys a firm", 11), ("OpenAI opens an office", 11)])
    assert known.days == 12
    assert known.weight("zetaware9") == 2  # written like a name and hardly used: a name
    assert known.weight("zscaler") == 1  # hardly used, an ordinary word
    assert known.weight("openai") == 1  # a household name is never a story by itself
    assert (known.weight("microsoft"), known.weight("windows"), known.weight("number3")) == (0, 0, 0)
    # A board that has no weeks of headlines yet cannot call anything uncommon: only names count.
    young = Vocabulary([("Zetaware9 hacked", DAY), ("Zscaler buys a firm", DAY)])
    assert (young.days, young.weight("zetaware9"), young.weight("zscaler")) == (0, 2, 0)


def test_a_name_links_two_headlines_across_languages() -> None:
    titles = ("1Password: Kundendaten entfleucht", "Hackers help themselves to 1Password's source code")
    assert linked(vocabulary((title, 11) for title in titles), *titles)


def test_two_uncommon_terms_link_and_one_does_not() -> None:
    one, other = "Crowdstrike kauft Zscaler für 44 Milliarden Dollar", "CrowdStrike splashes $44B on Zscaler"
    third = "Zscaler meldet Quartalszahlen"
    known = vocabulary([(one, 11), (other, 11), (third, 11)])
    assert linked(known, one, other)
    assert not linked(known, one, third)


def test_the_words_of_a_vendors_name_are_one_thing_shared() -> None:
    hack, note = "22 Organisationen über Check-Point-Server gehackt", "Check Point ZoneAlarm: Schwachstelle"
    # The headlines had "Check Point" on other days: the phrase is not a name, and its two words count once.
    often = vocabulary([("Check Point patcht Firewall", 2), ("Check Point Quantum im Test", 5), (hack, 11), (note, 11)])
    assert (often.weight("check"), often.weight("point")) == (1, 1)
    assert not linked(often, hack, note)
    # A phrase the headlines hardly used is a name of its own.
    one, other = "Datenpanne bei Entra Connect Health", "Entra: Microsoft warnt vor Datenabfluss in „Connect Health“"
    assert linked(vocabulary([(one, 11), (other, 11)]), one, other)


def test_two_household_names_that_rarely_meet_link() -> None:
    one, other = "OpenAI and Cisco unveil a Linux tool", "Cisco und OpenAI stellen Schutzschild vor"
    known = vocabulary([(one, 11), (other, 11), ("Ex-OpenAI employee granted bail", 11)])
    assert linked(known, one, other)
    assert not linked(known, one, "Ex-OpenAI employee granted bail")  # one household name is none
    # Google and Chrome meet every day, Microsoft and Windows too.
    assert not linked(known, "Google patches Chrome again", "Chrome: Google warnt")
    assert not linked(known, "Microsoft fixes Windows bug", "Windows: Microsoft warnt")


def test_ordinary_words_never_make_a_story() -> None:
    """2026-11-27, on the board: two unrelated articles under "shuts down"."""
    mine, cloud = "Wyoming uranium operation shuts down after cyberattack", "Rackspace shuts down Spot cloud platform"
    known = vocabulary([(mine, 11), (cloud, 11)])
    assert known.ordinary("shuts") and known.ordinary("down") and not known.ordinary("rackspace")
    assert not linked(known, mine, cloud)  # a phrase the headlines hardly used, and no name in it
    # Two uncommon words do not either, however they are written in one of the headlines.
    gang, campaign = (
        "New Inception extortion gang launches large-scale vishing campaign",
        "Hijacks via Vishing for Extortion",
    )
    known = vocabulary([(gang, 11), (campaign, 11)])
    assert known.weight("vishing") == 1 and known.ordinary("vishing")
    assert not linked(known, gang, campaign)
    # With a name among what is shared, the words around it count again.
    one, other = "US Treasury financial crimes unit breached", "U.S. Treasury's Financial Crimes Agency Goes Offline"
    assert linked(vocabulary([(one, 11), (other, 11)]), one, other)
    # A household name that is a word as well is no name: "edge" and "office" in two headlines are a coincidence.
    edge, office = "Attackers reach the office network through an edge device", "Edge device flaw opens office networks"
    assert not linked(vocabulary([(edge, 11), (office, 11)]), edge, office)


def test_headlines_days_apart_are_not_one_story() -> None:
    one, other = "Zetaware9 hacked", "Zetaware9: Kundendaten weg"
    known = vocabulary([(one, 8), (other, 11)])
    assert linked(known, one, (other, 71))
    assert not linked(known, one, (other, 73))


def test_linked_headlines_make_stories() -> None:
    links = {1: {2: frozenset({"x"})}, 2: {1: frozenset({"x"}), 3: frozenset({"y"})}, 3: {2: frozenset({"y"})}}
    assert stories([1, 2, 3, 4], links) == [[1, 2, 3], [4]]
    assert stories([1, 3, 4], links) == [[1], [3], [4]]  # 2 is not among them: it links nothing


def test_a_story_is_labelled_with_what_its_headlines_share() -> None:
    breach = [
        "1Password customer data stolen after employee GitHub account breach",
        "1Password: Kundendaten entfleucht",
        "Hackers help themselves to 1PASSWORD's source code",
    ]
    known = vocabulary((title, 11) for title in breach)
    assert label(breach, known) == ["1Password"]  # as most write it, not in capitals
    assert names(breach, known) == ["1password"]
    gang = [
        "Inception - possibly a ShinyHunters reboot - claims seven victims",
        "Okta links Shinyhunters-associated group to new INCEPTION leak site",
    ]
    assert label(gang, vocabulary((title, 11) for title in gang)) == ["Inception", "ShinyHunters"]
    vendor = ["Palo Alto Networks: Root-Lücke erst nach Monaten gepatcht", "Palo Alto: Angreifer attackieren Firewalls"]
    known = vocabulary((title, 11) for title in vendor)
    assert label(vendor, known) == ["Palo Alto"]  # the phrase, not its words
    assert names(vendor, known) == ["alto", "palo"]  # never written in lower case: names to ask the inventory for
    office = ["US Treasury financial crimes unit breached", "U.S. Treasury's Financial Crimes Agency Goes Offline"]
    known = vocabulary((title, 11) for title in office)
    assert label(office, known) == ["Treasury"]  # the name, not the words around it
    assert names(office, known) == ["treasury"]

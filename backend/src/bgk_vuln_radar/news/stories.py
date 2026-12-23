"""Stories on the news board: which headlines are about the same thing.

Most of what the press writes about has no CVE: a breach, a campaign, a takeover. Two headlines
tell one story when they share

- a **name**: a term written like one ("1Password", "CrowdStrike", "CIA": a digit among letters,
  a capital inside the word, or all capitals) that the headlines of the last weeks hardly used,
  or a phrase they hardly used that has a name in it ("Entra Connect Health", "Palo Alto");
- or two **uncommon** terms that do not stand together as one phrase, one of them a name
  ("Zscaler" and "Crowdstrike"): the words of a vendor's name are one thing shared, not two;
- or two well-known names that rarely meet in one headline ("OpenAI" and "Cisco").

**Ordinary words never make a story.** A term the headlines write in lower case somewhere
("shuts", "down", "vishing", "customer") is a word of the language, not a name, however rare
it is: "Wyoming uranium operation shuts down after cyberattack" and "Rackspace shuts down Spot
cloud platform" share a phrase the headlines hardly used, and nothing else (seen 2026-11-27).
What is shared has to contain a term that is never written in lower case.

What is common is told by the headlines themselves: a term seen on many of the last thirty days
(Microsoft, Chrome, the everyday words of both languages) says nothing about a story. A short
list of the words every security headline uses covers the first weeks, before the headlines can
tell, and a list of household names keeps "OpenAI" or "GitHub" from being a story of their own
while the board is young. Headlines more than three days apart are never one story.

Nothing of this is stored: the board works it out from the titles on every request, so a better
rule applies to what is already there.
"""

from __future__ import annotations

import re
import unicodedata
from collections import Counter, defaultdict
from collections.abc import Hashable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from itertools import combinations, pairwise

#: How far back the headlines are read to tell common terms from uncommon ones.
BACKGROUND = timedelta(days=30)
#: Headlines further apart are not one story.
STORY_SPAN = timedelta(hours=72)
#: With fewer days of headlines than this, nothing can be called uncommon yet: only names link.
MIN_DAYS = 7
#: A day counts as a day of headlines from this many on.
BUSY_DAY = 10
#: Terms in a story's label.
LABEL_TERMS = 2

_TOKEN = re.compile(r"[^\W_]+")
_POSSESSIVE = re.compile("['\u2019]s\\b")
#: "44B", "10k", "5G": amounts, not names.
_AMOUNT = re.compile(r"^\d+[^\W\d]?$")

#: Words that say nothing about which story a headline tells: the small words of English and German, and
#: what every security headline is made of. The headlines' own statistics take over as the weeks pass.
STOP_WORDS = frozenset(
    """
    the and for with from that this are was were has have had not but you your its their our his her they them
    will would can could should may might must into onto over under after before about than then when while
    where which who whom whose what why how all any some more most less much many few new now out off via per
    amid says said say also just still even yet only own same other another here there these those been being
    does did done make makes made get gets got take takes der die das den dem des ein eine einer einem einen
    eines und oder aber auch auf aus bei bis für mit nach von vom vor zum zur zwischen über unter gegen ohne
    durch als wie wenn weil dass ist sind war waren wird werden wurde wurden hat haben hatte kann können soll
    sollen muss müssen nicht nur noch schon mehr sehr sich sie wir ihr ihre ihren seinen seine keine kein neue
    neuer neues neuen jetzt bald erst wieder weiter weitere immer security sicherheit hackers hacker attack
    attacks attackers attacker angriff angriffe angriffen angreifer breach breached breaches data daten flaw
    flaws bug bugs vulnerability vulnerabilities schwachstelle schwachstellen lücke lücken sicherheitslücke
    sicherheitslücken critical kritische kritischer kritisch high exploit exploits exploited exploitation
    ausgenutzt malware ransomware phishing cyberattack cyberattacks cyberangriff cyberangriffe cyberangriffen
    cyber patch patches patched patcht update updates fix fixes fixed warns warnt warn warning warnung
    discloses disclosed confirms bestätigt reports report bericht researchers researcher forscher users user
    nutzer customer customers kunden kundendaten systems system systeme server servers access account accounts
    code remote zero day days tage million millionen billion milliarden company companies firm unternehmen
    government regierung campaign campaigns kampagne actor actors threat threats group gruppe gang stolen
    theft leak leaked leaks datenleck stole steal active actively found finds find used using uses use tool
    tools targets target targeted targeting hits hit affected affecting multiple mehrere version versions
    release released issue issues risk risks software hardware device devices geräte network networks netzwerk
    cloud online internet web site sites website websites app apps source personal information informationen
    ermöglicht ermöglichen codeausführung umgehen sicherheitsmaßnahmen sicherheitsvorkehrungen offenlegung
    manipulation denial service privilegieneskalation erlangen administratorrechten benutzerrechten
    spezifizierten dateien rce cvss cve sha llm soc api vpn ssh sql xss dos ddos poc iot ics mfa sso tls ssl
    dns http https url usb pdf sms cpu gpu apt siem edr xdr fbi cisa bsi nsa europol interpol usa nato gdpr
    dsgvo anzeige kommentar webinar podcast stormcast isc supply chain lieferkette
    """.split()
)

#: Names too well known to be a story by themselves; two of them that rarely meet in a headline are one.
HOUSEHOLD = frozenset(
    """
    microsoft google apple amazon aws meta facebook openai anthropic github gitlab cisco oracle ibm intel amd
    nvidia samsung huawei linux windows android ios ipados macos iphone ipad chrome firefox edge safari azure
    office outlook teams sharepoint exchange onedrive whatsapp telegram signal youtube twitter tiktok
    instagram linkedin wordpress vmware citrix fortinet sap adobe mozilla ubuntu debian docker kubernetes
    python java javascript npm pypi chatgpt claude gemini copilot powershell
    """.split()
)


@dataclass(frozen=True, slots=True)
class Headline[K: Hashable]:
    key: K
    feed: str
    title: str
    when: datetime


def _like_a_name(word: str, shouting: bool) -> bool:
    letters = sum(char.isalpha() for char in word)
    if letters >= 2 and any(char.isdigit() for char in word):
        return True  # 1Password, SYS010, Log4j
    if any(a.islower() and b.isupper() for a, b in pairwise(word)):
        return True  # OpenAI, vCenter, CrowdStrike
    return not shouting and letters >= 3 and word.isupper()  # CIA, MONAI; not in a headline all in capitals


def words(text: str) -> set[str]:
    """Every word of a text, without case: for asking whether a name is one of them."""
    return {word.casefold() for word in _TOKEN.findall(unicodedata.normalize("NFKC", text))}


def is_advert(title: str) -> bool:
    """golem.de marks sponsored items in its feed."""
    return title.startswith("Anzeige:")


def _plainness(word: str) -> int:
    """How a term is best shown: with its own capitals or digits, else as an ordinary word, else in capitals."""
    if any(char.isdigit() for char in word) or any(a.islower() and b.isupper() for a, b in pairwise(word)):
        return 0
    return 2 if word.isupper() else 1


def read_title(title: str) -> dict[str, tuple[str, bool]]:
    """The terms of a headline in their order: each as it is written there, and whether it is written like
    a name.

    Terms are compared without case; hyphens and dots separate ("Check-Point-Server", "Hex.pm"), the
    possessive is dropped, and numbers, amounts, words under three letters and stop words are left out.
    """
    text = _POSSESSIVE.sub("", unicodedata.normalize("NFKC", title))
    shouting = text.isupper()
    found: dict[str, tuple[str, bool]] = {}
    for word in _TOKEN.findall(text):
        term = word.casefold()
        if len(term) < 3 or term.isdigit() or _AMOUNT.match(term) or term in STOP_WORDS:
            continue
        named = _like_a_name(word, shouting)
        if term not in found or (named and not found[term][1]):
            found[term] = (word, named)
    return found


def _in_lower_case(title: str) -> set[str]:
    """The terms a headline writes in lower case: words of the language, as opposed to names."""
    text = _POSSESSIVE.sub("", unicodedata.normalize("NFKC", title))
    return {
        word
        for word in _TOKEN.findall(text)
        if word.islower() and word.isalpha() and len(word) >= 3 and word not in STOP_WORDS
    }


def _phrases(terms: Iterable[str]) -> set[tuple[str, str]]:
    """The terms that follow each other in a headline (stop words do not count as in between)."""
    return set(pairwise(terms))


class Vocabulary:
    """What the headlines of the last weeks say about a term: on how many days it was used, and whether it
    is written like a name. Built from ``(title, day)`` of every article in the background period."""

    def __init__(self, titles: Iterable[tuple[str, date]]) -> None:
        days: dict[str, set[date]] = defaultdict(set)
        phrases: dict[tuple[str, str], set[date]] = defaultdict(set)
        together: dict[tuple[str, str], set[date]] = defaultdict(set)
        per_day: Counter[date] = Counter()
        names: set[str] = set()
        ordinary: set[str] = set()
        for title, day in titles:
            per_day[day] += 1
            terms = read_title(title)
            ordinary |= _in_lower_case(title)
            for term, (_, named) in terms.items():
                days[term].add(day)
                if named:
                    names.add(term)
            for phrase in _phrases(terms):
                phrases[phrase].add(day)
            for pair in combinations(sorted(term for term in terms if term in HOUSEHOLD), 2):
                together[pair].add(day)
        self._days = {term: len(seen) for term, seen in days.items()}
        self._phrases = {phrase: len(seen) for phrase, seen in phrases.items()}
        self._together = {pair: len(seen) for pair, seen in together.items()}
        self._names = frozenset(names)
        self._ordinary = frozenset(ordinary)
        #: Days with enough headlines to count.
        self.days = sum(1 for count in per_day.values() if count >= BUSY_DAY)
        self._rare = max(2, round(0.15 * self.days))
        self._uncommon = max(3, round(0.25 * self.days))

    def weight(self, term: str) -> int:
        """2 for a name (alone enough for a link), 1 for an uncommon term (two are), 0 for a common one."""
        seen = self._days.get(term, 0)
        if term in self._names and term not in HOUSEHOLD and seen <= self._rare:
            return 2
        if self.days >= MIN_DAYS and seen <= self._uncommon:
            return 1
        return 0

    def ordinary(self, term: str) -> bool:
        """A word of the language: the headlines write it in lower case somewhere."""
        return term in self._ordinary

    def strength(self, one: Sequence[str], other: Sequence[str]) -> int:
        """What two headlines (their terms in order) share, in all; 2 and more make a link.

        Shared terms that follow each other in both headlines are one thing shared: a phrase. It counts as
        a name if one of its terms is one or if the headlines hardly used the phrase, and as one uncommon
        term otherwise, however many words it has. What consists of ordinary words only counts nothing.
        """
        shared = [term for term in one if term in set(other)]
        both = _phrases(one) & _phrases(other)
        group = {term: term for term in shared}

        def root(term: str) -> str:
            while group[term] != term:
                term = group[term]
            return term

        for first, second in both:
            group[root(first)] = root(second)
        worth: dict[str, int] = defaultdict(int)
        named: set[str] = set()
        for term in shared:
            worth[root(term)] = max(worth[root(term)], self.weight(term))
            if self.weight(term) and not self.ordinary(term):
                named.add(root(term))
        for first, second in both:
            if worth[root(first)] == 1 and self._phrases.get((first, second), 0) <= self._rare:
                worth[root(first)] = 2
        total = sum(value for unit, value in worth.items() if unit in named)
        if total < 2 and self.rare_pair(sorted(shared)) is not None:
            return 2
        return total

    def rare_pair(self, terms: Iterable[str]) -> tuple[str, str] | None:
        """Two household names among ``terms`` that the headlines rarely had together: the first such pair,
        in the order given. Not what is a word as well ("edge", "teams", "office")."""
        known = [term for term in dict.fromkeys(terms) if term in HOUSEHOLD and not self.ordinary(term)]
        for a, b in combinations(known, 2):
            if self._together.get((min(a, b), max(a, b)), 0) <= self._rare:
                return a, b
        return None


def link[K: Hashable](headlines: Sequence[Headline[K]], vocabulary: Vocabulary) -> dict[K, dict[K, frozenset[str]]]:
    """Which headlines tell the same story, with the terms that say so. Symmetric."""
    by_term: dict[str, list[Headline[K]]] = defaultdict(list)
    for headline in headlines:
        for term in read_title(headline.title):
            if vocabulary.weight(term) or term in HOUSEHOLD:
                by_term[term].append(headline)
    shared: dict[tuple[K, K], set[str]] = defaultdict(set)
    for term, members in by_term.items():
        for a, b in combinations(members, 2):
            if abs(a.when - b.when) <= STORY_SPAN:
                shared[(a.key, b.key)].add(term)
    read = {headline.key: list(read_title(headline.title)) for headline in headlines}
    links: dict[K, dict[K, frozenset[str]]] = defaultdict(dict)
    for (left, right), terms in shared.items():
        if vocabulary.strength(read[left], read[right]) >= 2:
            links[left][right] = links[right][left] = frozenset(terms)
    return links


def stories[K: Hashable](keys: Sequence[K], links: Mapping[K, Mapping[K, frozenset[str]]]) -> list[list[K]]:
    """The groups of linked headlines among ``keys``, each in the order given; single headlines too."""
    parent = {key: key for key in keys}

    def root(key: K) -> K:
        while parent[key] != key:
            parent[key] = parent[parent[key]]
            key = parent[key]
        return key

    for key in keys:
        for other in links.get(key, {}):
            if other in parent:
                parent[root(key)] = root(other)
    groups: dict[K, list[K]] = defaultdict(list)
    for key in keys:
        groups[root(key)].append(key)
    return list(groups.values())


def label(titles: Sequence[str], vocabulary: Vocabulary) -> list[str]:
    """What a story is about, in a word or two: the names most of its headlines share, as written there; or
    the household names that met; or else its uncommon terms."""
    read = [read_title(title) for title in titles]
    count: Counter[str] = Counter(term for terms in read for term in terms)
    forms: dict[str, Counter[str]] = defaultdict(Counter)
    for terms in read:
        for term, (word, _) in terms.items():
            forms[term][word] += 1
    # "CrowdStrike" rather than "Crowdstrike", "Inception" rather than "INCEPTION"; then the form most used.
    written = {term: min(seen, key=lambda word: (_plainness(word), -seen[word])) for term, seen in forms.items()}
    position = {term: index for index, term in enumerate(written)}
    shared = [term for term, n in count.items() if n >= 2] or list(count)
    shared.sort(key=lambda term: (-count[term], position[term]))  # the most used first, then as they came
    names = [term for term in shared if vocabulary.weight(term) == 2]
    pair = vocabulary.rare_pair(shared)
    uncommon = [term for term in shared if vocabulary.weight(term) == 1]
    # A name before the words around it: "Treasury", not "Treasury Financial Crimes".
    proper = [term for term in uncommon if not vocabulary.ordinary(term)]
    chosen = names or (list(pair) if pair else proper or uncommon)
    chosen = chosen[: LABEL_TERMS if names or pair or proper else LABEL_TERMS + 1]
    # Terms that follow each other in the headlines are shown as the phrase they are ("Palo Alto").
    follows = Counter(phrase for terms in read for phrase in _phrases(terms))
    chosen.sort(key=lambda term: position[term])
    shown: list[str] = []
    for index, term in enumerate(chosen):
        if index and follows[(chosen[index - 1], term)] >= 2:
            shown[-1] += " " + written[term]
        else:
            shown.append(written[term])
    return shown


def names(titles: Sequence[str], vocabulary: Vocabulary) -> list[str]:
    """The names two or more of a story's headlines share, without case: what to ask the inventory for.
    Not ordinary words, and not household names (nearly every site has something of Microsoft's)."""
    count: Counter[str] = Counter(term for title in titles for term in read_title(title))
    return sorted(
        term
        for term, n in count.items()
        if n >= 2 and vocabulary.weight(term) and not vocabulary.ordinary(term) and term not in HOUSEHOLD
    )

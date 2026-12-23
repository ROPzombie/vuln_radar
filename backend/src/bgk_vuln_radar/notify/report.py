"""What a digest or a P1 mail reports, and its text and HTML, in English or German.

A digest covers the news of a site or a team since the last one: the findings
that are P1 or P2 now, by software entry, each entry with its CVEs, why, the
version an update would bring and a link (Oracle's Firefox update of
2026-10-26 fixed 48 CVEs: one entry per Firefox, not 48 lines each); P3 and P4
counted; and the findings resolved meanwhile. The binary packages of one
Ubuntu source package are one entry, with one line per CVE (Ubuntu's update
of 2026-10-27 named 74 CVEs on each of MariaDB's nine packages); the totals
count findings. The software entries of one product that the same update
settles are one entry too, with their number and their versions' (2026-12-09:
Chrome stood on 91 entries of one site, each with the same CVEs). Findings
resolved since, or triaged as not affected or mitigated, are left out. A P1
mail lists its P1 findings the same way. Titles come from the vulnerability data, untrusted text:
escaped in the HTML, and left in their language (English, mostly).
"""

from __future__ import annotations

import re
import uuid
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from jinja2 import (
    BaseLoader,
    ChoiceLoader,
    Environment,
    FileSystemLoader,
    PackageLoader,
    StrictUndefined,
    select_autoescape,
)
from jinja2.sandbox import SandboxedEnvironment
from sqlalchemy import ColumnElement, func, select, true
from sqlalchemy.ext.asyncio import AsyncSession

from bgk_vuln_radar.matching.fixes import first_fix, highest, no_fix_yet
from bgk_vuln_radar.models import Finding, FindingEvent, SoftwareTeam, Vulnerability
from bgk_vuln_radar.models.finding import MAIL_KINDS
from bgk_vuln_radar.normalize.oval import UBUNTU_FEED
from bgk_vuln_radar.notify.recipients import Scope

LOCAL_TIME = ZoneInfo("Europe/Berlin")
PRIORITIES = ("P1", "P2", "P3", "P4")
#: Listed one by one; the others are counted.
LISTED = ("P1", "P2")
#: Software entries listed per priority at most; the radar has the rest (a link to all).
MAX_SOFTWARE = 50
#: Vulnerabilities named of one software entry; the rest are counted, with a link to the entry's findings.
MAX_PER_SOFTWARE = 5
#: Findings one by one per priority at most (``groups``, for templates copied before the entries).
MAX_LISTED = 100
#: Triage after which news about a finding is no news to anyone (an accepted risk too: what made it end is
#: news again, with the finding open again).
_LEFT_OUT = ("resolved", "not_affected", "mitigated", "risk_accepted")
#: News that a report names only where nothing else happened to the finding: a fix named, or a detection by
#: InsightVM, does not hide that it is new, back again or raised. Lower ranks first; others rank 0.
_RANK = {"fix": 1, "detected": 2}


@dataclass(frozen=True, slots=True)
class Item:
    finding_id: uuid.UUID
    vuln_id: str
    title: str
    vendor: str
    product: str
    version: str
    platform: str
    priority: str
    reason: str
    #: ``new``, ``reopened`` or ``raised`` (from ``previous``).
    kind: str
    previous: str | None = None
    #: The software entry; None once it is gone.
    software_id: uuid.UUID | None = None
    #: The version that fixes it, in its version order (``matching/fixes.py``), and the advisory naming it.
    fixed: str | None = None
    scheme: str = "generic"
    advisory: str = ""
    #: The distribution has no fix for it yet.
    unfixed: bool = False
    #: When the news came (its latest event).
    at: datetime | None = None
    #: The Ubuntu source package (or kernel) it was found under, e.g. ``ubuntu:24.04/src:mariadb``.
    source: str = ""


@dataclass(frozen=True, slots=True)
class Report:
    scope: Scope
    since: datetime | None
    until: datetime
    #: The findings now P1 or P2, most urgent first.
    items: list[Item] = field(default_factory=list)
    #: Findings with news, by their priority now, and ``resolved``.
    counts: dict[str, int] = field(default_factory=dict)
    #: The events reported (a P1 mail marks them as sent).
    event_ids: list[int] = field(default_factory=list)

    @property
    def news(self) -> int:
        return sum(self.counts.get(p, 0) for p in PRIORITIES)


@dataclass(frozen=True, slots=True)
class Rendered:
    subject: str
    text: str
    html: str


def _in_scope(scope: Scope) -> ColumnElement[bool]:
    if scope.team_id is None:
        return true()
    owned = select(SoftwareTeam.software_id).where(SoftwareTeam.team_id == scope.team_id)
    return Finding.software_id.in_(owned)


def _sort_key(item: Item) -> tuple[str, str, str, str]:
    return item.priority, item.vendor.lower(), item.product.lower(), item.vuln_id


async def _gather(db: AsyncSession, scope: Scope, *where: ColumnElement[bool]) -> tuple[list[Item], list[int]]:
    """The findings of ``scope`` with events matching ``where``, the latest event of each; and the event ids."""
    return await gather(db, scope.site_id, _in_scope(scope), *where)


async def gather(db: AsyncSession, site_id: uuid.UUID, *where: ColumnElement[bool]) -> tuple[list[Item], list[int]]:
    """The site's findings with events matching ``where`` (which says whose: a team's, a user's teams'), the
    latest event of each (of the lowest ``_RANK``), the most urgent first; and the event ids. Settled findings
    are left out."""
    rows = await db.execute(
        select(FindingEvent, Finding, Vulnerability.title)
        .join(Finding, Finding.id == FindingEvent.finding_id)
        .join(Vulnerability, Vulnerability.id == Finding.vuln_id)
        .where(FindingEvent.site_id == site_id, Finding.status.not_in(_LEFT_OUT), *where)
        .order_by(FindingEvent.at, FindingEvent.id)
    )
    latest: dict[uuid.UUID, Item] = {}
    event_ids: list[int] = []
    for event, finding, title in rows:
        event_ids.append(event.id)
        shown = latest.get(finding.id)
        if shown is not None and _RANK.get(event.kind, 0) > _RANK.get(shown.kind, 0):
            continue
        fix = first_fix(finding.evidence or [])
        sources = sorted(str(e.get("key", "")) for e in finding.evidence or [] if e.get("feed") == UBUNTU_FEED)
        latest[finding.id] = Item(
            finding_id=finding.id,
            vuln_id=finding.vuln_id,
            title=title or "",
            vendor=finding.vendor,
            product=finding.product,
            version=finding.version,
            platform=finding.platform,
            priority=finding.priority,
            reason=finding.priority_reason,
            kind=event.kind,
            previous=event.previous,
            software_id=finding.software_id,
            fixed=fix.version if fix else None,
            scheme=fix.scheme if fix else "generic",
            advisory=fix.advisory if fix else "",
            unfixed=no_fix_yet(finding.evidence or []),
            at=event.at,
            source=sources[0] if sources else "",
        )
    return sorted(latest.values(), key=_sort_key), event_ids


async def digest_report(db: AsyncSession, scope: Scope, since: datetime, until: datetime) -> Report:
    """The news of ``scope`` after ``since`` up to ``until``."""
    mailed = FindingEvent.kind.in_(MAIL_KINDS)
    items, event_ids = await _gather(db, scope, FindingEvent.at > since, FindingEvent.at <= until, mailed)
    counts = {p: sum(1 for item in items if item.priority == p) for p in PRIORITIES}
    counts["resolved"] = (
        await db.scalar(
            select(func.count()).where(
                Finding.site_id == scope.site_id,
                Finding.status == "resolved",
                Finding.resolved_at > since,
                Finding.resolved_at <= until,
                _in_scope(scope),
            )
        )
        or 0
    )
    listed = [item for item in items if item.priority in LISTED]
    return Report(scope, since, until, listed, counts, event_ids)


async def alert_report(db: AsyncSession, scope: Scope, event_ids: Sequence[int], until: datetime) -> Report:
    """The findings of ``scope`` that ``event_ids`` (new P1 events of its site) concern."""
    items, found = await _gather(
        db, scope, FindingEvent.id.in_(list(event_ids)), Finding.priority == "P1", FindingEvent.kind.in_(MAIL_KINDS)
    )
    return Report(scope, None, until, items, {"P1": len(items)}, found)


# --- words -----------------------------------------------------------------------------
#
# The wording and layout are templates (``templates/``): ``words.<language>.j2`` holds every
# sentence and name of a language, ``digest.*.j2`` and ``alert.*.j2`` the subject, text and
# HTML. A file of the same name in the host's mail-templates folder (``RADAR_MAIL_TEMPLATES_DIR``)
# takes precedence, so the wording can change without a release.

LANGUAGES = ("en", "de")
_COLORS = {"P1": "#c92a2a", "P2": "#e8590c", "P3": "#f08c00", "P4": "#868e96"}
_BLANK_LINES = re.compile(r"\n{3,}")
_TRAILING_SPACE = re.compile(r"[ \t]+\n")


def _when(value: datetime, weekdays: Sequence[str]) -> str:
    """``Mon 27.10.2026, 07:00`` in German time, with the template's names of the weekdays."""
    local = value.astimezone(LOCAL_TIME)
    return f"{weekdays[local.weekday()]} {local:%d.%m.%Y, %H:%M}"


def _day(value: datetime, weekdays: Sequence[str]) -> str:
    """``Mon 27.10.2026``."""
    return _when(value, weekdays).partition(",")[0]


def _translate(text: str, table: Mapping[str, str]) -> str:
    """``text`` with each key of ``table`` replaced by its value, in the table's order."""
    for source, target in table.items():
        text = text.replace(source, target)
    return text


class _WordsForHtml(BaseLoader):
    """Serves ``words.<language>.html.j2``: the wording file ``words.<language>.j2``, read as an HTML template.

    The HTML templates import the wording under that name. Jinja2 takes what a macro returns for safe
    markup, so a value that reaches a mail through a macro of the wording ("update to <version>", a site's
    name in the last line) is escaped only if the macro's own template escapes: under its plain name the
    wording does not, and must not for the text part. Until 2026-11-27 the HTML part used the plain name.
    """

    def __init__(self, inner: BaseLoader) -> None:
        self._inner = inner

    def get_source(self, environment: Environment, template: str) -> tuple[str, str | None, Callable[[], bool] | None]:
        if template.startswith("words.") and template.endswith(".html.j2"):
            template = template.removesuffix(".html.j2") + ".j2"
        return self._inner.get_source(environment, template)

    def list_templates(self) -> list[str]:
        return self._inner.list_templates()


@lru_cache(maxsize=4)
def templates(folder: Path | None = None) -> SandboxedEnvironment:
    """The mail templates: those in ``folder`` (the host's mail-templates) before the radar's own.

    Sandboxed, HTML escaped in the ``*.html.j2`` templates (the wording they import included, see
    ``_WordsForHtml``), and strict: a misspelt name in a changed template is an error, not an empty gap in
    the mail. Not cached: a file put into the folder counts from the next mail on (Jinja2's cache would keep
    the radar's own until a restart).
    """
    loaders: list[BaseLoader] = [FileSystemLoader(str(folder))] if folder is not None and folder.is_dir() else []
    loaders.append(PackageLoader("bgk_vuln_radar.notify", "templates"))
    environment = SandboxedEnvironment(
        loader=_WordsForHtml(ChoiceLoader(loaders)),
        autoescape=select_autoescape(enabled_extensions=("html.j2",), default_for_string=False, default=False),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
        cache_size=0,
    )
    environment.filters.update(when=_when, day=_day, translate=_translate)
    return environment


def links(
    public_url: str,
    scope: Scope,
    item: Item | None = None,
    software: uuid.UUID | None = None,
    since: datetime | None = None,
    source: str = "",
    product: str = "",
) -> str:
    """The findings of the scope in the radar, one finding, those of one software entry, of one Ubuntu
    source package's binary packages, or those a search for ``product`` finds (the entries of one product;
    the search takes a part of a name, so "Chrome" finds "Chrome Remote Desktop" too); with ``since``, those
    with news since then (the findings page reads ``site``, ``finding``, ``software``, ``source``, ``q`` and
    ``since``)."""
    query: dict[str, Any] = {"site": scope.site_slug}
    if item is not None:
        query["finding"] = str(item.finding_id)
    elif source:
        query["source"] = source
    elif product:
        query["q"] = product
    elif software is not None:
        query["software"] = str(software)
    if since is not None and item is None:
        query["since"] = since.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return f"{public_url}/findings?{urlencode(query)}"


def _shown(version: str) -> str:
    """Epoch 0 says nothing: "0:153.5.0-1.0.1.el9_8" is "153.5.0-1.0.1.el9_8", as in the radar's pages."""
    return version.removeprefix("0:")


def _named(product: str, version: str, platform: str) -> str:
    name = " ".join(part for part in (product, _shown(version)) if part)
    return f"{name} ({platform})" if platform else name


def _software(item: Item, product: str = "") -> str:
    return _named(product or item.product, item.version, item.platform)


@dataclass(frozen=True, slots=True)
class SoftwareNews:
    """One software entry's news: one finding per vulnerability, the most urgent first; how many of each
    priority; the version an update would bring (the highest of their fixes) and the advisories naming it,
    or whether the distribution has no fix yet. Or the news of several binary packages of one Ubuntu source
    package (``source``), or of several software entries of one product (``covers``), each vulnerability by
    its most urgent finding."""

    items: list[Item]
    counts: Counter[str]
    update_to: str | None
    advisories: list[str]
    no_fix: bool
    #: The software entries it covers.
    members: tuple[uuid.UUID, ...] = ()
    #: The source package's key (``ubuntu:24.04/src:mariadb``) where it covers several packages.
    source: str = ""
    #: The software entries of one product it stands for (``by_product``), with their versions and platforms.
    covers: int = 1
    versions: tuple[str, ...] = ()
    platforms: tuple[str, ...] = ()

    @property
    def priority(self) -> str:
        return self.items[0].priority

    @property
    def packages(self) -> int:
        """The binary packages of its source package; 1 without one."""
        return len(self.members) if self.source else 1

    @property
    def product(self) -> str:
        """What it is called: the product, or the source package's name ("mariadb")."""
        return self.source.rpartition(":")[2] if self.source else self.items[0].product


def _news(found: Iterable[Item]) -> SoftwareNews:
    """The news of findings that belong together: one line per vulnerability, by its most urgent finding."""
    found = sorted(found, key=lambda item: (item.priority, item.vuln_id))
    lines: dict[str, Item] = {}
    for item in found:
        lines.setdefault(item.vuln_id, item)
    shown = list(lines.values())
    members = tuple(dict.fromkeys(item.software_id for item in found if item.software_id is not None))
    best = highest([(item.fixed, item.scheme) for item in found if item.fixed])
    advisories = sorted({item.advisory for item in found if item.advisory and item.fixed == best})
    no_fix = best is None and all(item.unfixed for item in found)
    source = shown[0].source if len(members) > 1 else ""
    return SoftwareNews(shown, Counter(item.priority for item in shown), best, advisories, no_fix, members, source)


def _order(news: SoftwareNews) -> tuple[Any, ...]:
    """The most urgent first, then the largest."""
    first, counts = news.items[0], news.counts
    return first.priority, -counts["P1"], -counts["P2"], -len(news.items), news.product.lower(), _software(first)


def by_software(items: Iterable[Item]) -> list[SoftwareNews]:
    """The findings by software entry, the most urgent first, then the largest (the mails and the radar). The
    binary packages of one Ubuntu source package on one platform are one entry: they share its CVEs."""
    grouped: dict[object, list[Item]] = defaultdict(list)
    for item in items:
        grouped[(item.source, item.platform) if item.source else item.software_id or item.finding_id].append(item)
    return sorted((_news(found) for found in grouped.values()), key=_order)


def by_product(entries: Iterable[SoftwareNews]) -> list[SoftwareNews]:
    """The software entries of one product that the same update settles, as one entry (the mails): a browser
    stands in the inventory once per version and platform, a new CVE is found on each, and a line per entry
    buries what else is new. Entries whose updates differ stay apart (the branches of Java, a package on two
    distributions), and so does an Ubuntu source package's entry. The name is the vendor's and the product's
    as the inventory spells them: no likeness."""
    grouped: dict[object, list[SoftwareNews]] = defaultdict(list)
    for position, news in enumerate(entries):
        first = news.items[0]
        same = (first.vendor.casefold(), first.product.casefold(), news.update_to, news.no_fix)
        grouped[position if news.source or not first.product else same].append(news)
    return sorted((group[0] if len(group) == 1 else _together(group) for group in grouped.values()), key=_order)


def _together(group: Sequence[SoftwareNews]) -> SoftwareNews:
    found = [item for news in group for item in news.items]
    return replace(
        _news(found),
        source="",  # a package alone in its source package, on two releases: one product, not one source
        covers=len(group),
        versions=tuple(sorted({_shown(item.version) for item in found})),
        platforms=tuple(sorted({item.platform for item in found})),
    )


def _label(news: SoftwareNews) -> str:
    """What an entry is called: product, version and platform; where it stands for several software entries,
    the version and the platform only if they share them."""
    if news.covers == 1:
        return _software(news.items[0], news.product)
    version = news.versions[0] if len(news.versions) == 1 else ""
    platform = news.platforms[0] if len(news.platforms) == 1 else ""
    return _named(news.product, version, platform)


def _entries(
    report: Report, public_url: str, findings: Mapping[uuid.UUID, dict[str, Any]], since: datetime | None
) -> list[dict[str, Any]]:
    """The software entries of a mail (``by_software``, those of one product together: ``by_product``); each
    entry's link shows its news ``since``."""
    entries = []
    for news in by_product(by_software(report.items)):
        first, counts = news.items[0], news.counts
        alone = len(news.items) == 1 and news.packages == 1 and news.covers == 1
        entries.append(
            {
                "software": _label(news),
                "product": news.product,
                "packages": news.packages,
                "covers": news.covers,
                "versions": max(len(news.versions), 1),
                "priority": news.priority,
                "count": len(news.items),
                "counts": ", ".join(f"{counts[p]} {p}" for p in PRIORITIES if counts[p]) if len(counts) > 1 else "",
                "update_to": _shown(news.update_to or ""),
                "no_fix": news.no_fix,
                "advisories": ", ".join(news.advisories[:3]),
                "findings": [findings[item.finding_id] for item in news.items[:MAX_PER_SOFTWARE]],
                "more": max(len(news.items) - MAX_PER_SOFTWARE, 0),
                "link": findings[first.finding_id]["link"]
                if alone
                else links(
                    public_url,
                    report.scope,
                    software=first.software_id,
                    since=since,
                    source=news.source,
                    product=news.product if news.covers > 1 else "",
                ),
            }
        )
    return entries


def context(report: Report, public_url: str, language: str) -> dict[str, Any]:
    """What the templates get (``templates/digest.txt.j2`` names it), and the Teams cards (``teams.py``)."""
    scope, counts = report.scope, report.counts
    findings = [
        {
            "vuln_id": item.vuln_id,
            "title": item.title[:300],
            "software": _software(item),
            "product": item.product,
            "priority": item.priority,
            "reason": item.reason,
            "kind": item.kind,
            "previous": item.previous or "",
            "link": links(public_url, scope, item),
        }
        for item in report.items
    ]
    # The digest's start; a P1 mail's: its first news.
    since = report.since or min((item.at for item in report.items if item.at is not None), default=None)
    by_id = {item.finding_id: finding for item, finding in zip(report.items, findings, strict=True)}
    entries = _entries(report, public_url, by_id, since)
    sections = [
        {"priority": p, "entries": part[:MAX_SOFTWARE], "more": max(len(part) - MAX_SOFTWARE, 0)}
        for p in LISTED
        if (part := [entry for entry in entries if entry["priority"] == p])
    ]
    groups = [(p, [f for f in findings if f["priority"] == p][:MAX_LISTED]) for p in LISTED]
    return {
        "language": language if language in LANGUAGES else "en",
        "scope": {"title": scope.title, "site": scope.site_name, "team": scope.team_name or ""},
        "since": report.since,
        "until": report.until,
        "news": report.news,
        "sections": sections,
        "software_entries": len(entries),
        "groups": [(priority, group) for priority, group in groups if group],
        "count": len(findings),
        "first": findings[0] if findings else None,
        "listed": ", ".join(f"{counts[p]} {p}" for p in LISTED if counts.get(p)),
        "others": ", ".join(f"{counts[p]} {p}" for p in ("P3", "P4") if counts.get(p)),
        "resolved": counts.get("resolved", 0),
        "overview": links(public_url, scope, since=since),
        "colors": _COLORS,
    }


def render_words(kind: str, words: Mapping[str, Any], folder: Path | None) -> Rendered:
    """The subject, text and HTML of a mail of ``kind`` (``<kind>.subject.j2``, ``.txt.j2``, ``.html.j2``)
    from what its templates are given.

    Raises:
        jinja2.TemplateError: A changed template is broken.
    """
    environment = templates(folder)
    subject = " ".join(environment.get_template(f"{kind}.subject.j2").render(words).split())
    text = environment.get_template(f"{kind}.txt.j2").render(words)
    text = _BLANK_LINES.sub("\n\n", _TRAILING_SPACE.sub("\n", text)).strip() + "\n"
    return Rendered(subject, text, environment.get_template(f"{kind}.html.j2").render(words))


def _render(kind: str, report: Report, public_url: str, language: str, folder: Path | None) -> Rendered:
    """The subject, text and HTML of a ``digest`` or ``alert``."""
    return render_words(kind, context(report, public_url, language), folder)


def render_digest(report: Report, public_url: str, language: str = "en", folder: Path | None = None) -> Rendered:
    return _render("digest", report, public_url, language, folder)


def render_alert(report: Report, public_url: str, language: str = "en", folder: Path | None = None) -> Rendered:
    return _render("alert", report, public_url, language, folder)

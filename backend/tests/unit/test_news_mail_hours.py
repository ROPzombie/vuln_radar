"""The news mail's hours, and which entries are one (notify/news.py)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from bgk_vuln_radar.notify.news import Everyone, Member, is_mail_time, mail_hours, together
from bgk_vuln_radar.schemas.news import NewsItemOut

from conftest import make_settings


def at(day: int, hour: int, minute: int = 0, month: int = 11) -> datetime:
    """A time in November 2026 (the 23rd is a Monday), in UTC: German time is an hour ahead in winter."""
    return datetime(2026, month, day, hour, minute, tzinfo=UTC)


def test_the_mail_goes_out_on_weekdays_by_day_in_german_time() -> None:
    settings = make_settings()
    assert mail_hours(settings) == (7, 18)
    assert not is_mail_time(at(23, 5, 59), settings)  # Monday 06:59
    assert is_mail_time(at(23, 6, 0), settings)  # Monday 07:00
    assert is_mail_time(at(27, 16, 59), settings)  # Friday 17:59
    assert not is_mail_time(at(27, 17, 0), settings)  # Friday 18:00
    assert not is_mail_time(at(28, 10), settings) and not is_mail_time(at(29, 10), settings)  # the weekend
    assert is_mail_time(datetime(2026, 7, 6, 5, 0, tzinfo=UTC), settings)  # a Monday in summer: 07:00 is 05:00 UTC


def test_the_hours_can_be_set_and_are_checked() -> None:
    assert mail_hours(make_settings(news_mail_hours="6-22")) == (6, 22)
    assert mail_hours(make_settings(news_mail_hours="")) == (7, 18)  # docker compose passes an unset variable so
    assert is_mail_time(at(23, 20), make_settings(news_mail_hours="0-24"))
    for wrong in ("18-7", "7", "7-25", "seven-eight"):
        with pytest.raises(ValidationError):
            make_settings(news_mail_hours=wrong)


def test_who_sees_what() -> None:
    site, team = uuid.uuid4(), uuid.uuid4()
    assert Everyone().role_in(site) == "viewer" and Everyone().teams_in(site) == {}
    assert Member(admin=True).role_in(site) == "owner"
    member = Member(admin=False, site_roles={}, team_roles={site: {team: "analyst"}})
    assert member.role_in(site) is None and member.teams_in(site) == {team: "analyst"}


def item(key: str, kind: str = "cve") -> NewsItemOut:
    now = datetime(2026, 11, 26, tzinfo=UTC)
    return NewsItemOut(
        key=key,
        kind=kind,  # type: ignore[arg-type]
        cve_id=key.removeprefix("cve:") if kind == "cve" else None,
        title=key,
        cvss_score=None,
        cvss_severity=None,
        epss=None,
        kev=False,
        first_seen=now,
        last_seen=now,
        sites=[],
        articles=[],
        findings=[],
        announcement=True,
    )


def test_cves_of_the_same_articles_are_one_entry_of_a_mail() -> None:
    one, two, three = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    items = [
        item("cve:CVE-1"),
        item("cve:CVE-2"),
        item("story:x", "story"),
        item("cve:CVE-3"),
        item("notice:n", "notice"),
    ]
    articles = {
        "cve:CVE-1": [one, two],
        "cve:CVE-2": [two, one],  # the same two articles
        "cve:CVE-3": [one, two, three],  # one more: another piece of news
        "story:x": [one, two],  # a story is never merged
        "notice:n": [three],
    }
    groups = [[entry.key for entry in group] for group in together(items, articles)]
    assert groups == [["cve:CVE-2", "cve:CVE-1"], ["story:x"], ["cve:CVE-3"], ["notice:n"]]  # the newer ID first

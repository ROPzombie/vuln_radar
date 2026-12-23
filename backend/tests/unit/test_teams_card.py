"""The Teams cards: what a digest and a P1 card say, and that they stay within Teams' size."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

import pytest
from pydantic import SecretStr, ValidationError

from bgk_vuln_radar.notify.recipients import Scope
from bgk_vuln_radar.notify.report import Item, Report
from bgk_vuln_radar.notify.teams import MAX_BYTES, card, ready, sample_card

from conftest import make_settings

SCOPE = Scope(uuid.UUID(int=1), "bga", "BG Alpha")
UNTIL = datetime(2026, 10, 29, 6, 0, tzinfo=UTC)


def item(cve: str, product: str = "Widget", version: str = "1.0", priority: str = "P1", **extra: object) -> Item:
    fields: dict[str, object] = {
        "finding_id": uuid.uuid5(uuid.NAMESPACE_URL, f"{product}{version}{cve}"),
        "vuln_id": cve,
        "title": f"A flaw in {product}",
        "vendor": "Acme",
        "product": product,
        "version": version,
        "platform": "Ubuntu Linux 24.04",
        "priority": priority,
        "reason": "in CISA KEV" if priority == "P1" else "CVSS 9.8",
        "kind": "new",
        "software_id": uuid.uuid5(uuid.NAMESPACE_URL, f"{product}{version}"),
        "fixed": "2.0",
    }
    return Item(**{**fields, **extra})  # type: ignore[arg-type]


def body(message: dict) -> list[str]:  # type: ignore[type-arg]
    return [block["text"] for block in message["attachments"][0]["content"]["body"]]


def test_a_p1_card_names_the_site_the_software_and_the_cves() -> None:
    report = Report(SCOPE, None, UNTIL, [item("CVE-2026-1"), item("CVE-2026-2")], {"P1": 2}, [1, 2])
    message = card("alert", report, "https://radar.example")
    content = message["attachments"][0]["content"]
    assert (message["type"], content["version"], content["actions"][0]["url"]) == (
        "message",
        "1.4",
        "https://radar.example/findings?site=bga",
    )
    texts = body(message)
    assert texts[0] == "BG Alpha: 2 new P1 findings"
    assert texts[2] == "2 **P1**"
    assert texts[3] == "P1 · Critical Priority / Immediate Action"
    assert texts[4].startswith(
        "**Widget 1.0 (Ubuntu Linux 24.04)** · 2 CVEs · update to 2.0 — [open](https://radar.example/findings?site=bga&software="
    )
    assert (
        texts[5].startswith("[CVE-2026-1](https://radar.example/findings?site=bga&finding=")
        and "in CISA KEV" in texts[5]
    )
    assert content["body"][0]["color"] == "attention"


def test_a_digest_card_counts_and_lists_by_priority_within_the_size() -> None:
    items = [item("CVE-2026-1")] + [
        item(f"CVE-2026-{n}", product=f"Gadget *{n}*", version=str(n), priority="P2", fixed=None, unfixed=True)
        for n in range(2, 40)
    ]
    counts = {"P1": 1, "P2": 38, "P3": 5, "P4": 7, "resolved": 3}
    report = Report(SCOPE, UNTIL.replace(day=28), UNTIL, items, counts, [])
    message = card("digest", report, "https://radar.example")
    texts = body(message)
    assert texts[0] == "BG Alpha: digest, 51 findings with news"
    assert texts[1].startswith("What changed since Wed 28 Oct 2026, 07:00 up to Thu 29 Oct 2026, 07:00")
    assert texts[2] == "1 **P1**, 38 **P2** · 5 P3, 7 P4 · 3 resolved"
    assert any("**Gadget \\*" in t and "(Ubuntu Linux 24.04)** · no fix yet — [open]" in t for t in texts)  # escaped
    assert (
        texts[-1]
        == "[and 28 more software entries](https://radar.example/findings?site=bga&since=2026-10-28T06%3A00%3A00Z)"
    )
    assert len(json.dumps(message)) <= MAX_BYTES
    # Many more: the card lists fewer entries rather than exceed the size.
    huge = Report(
        SCOPE, None, UNTIL, [item(f"CVE-2026-{n}", product=f"Thing {n}" * 20) for n in range(300)], {"P1": 300}, []
    )
    assert len(json.dumps(card("alert", huge, "https://radar.example"))) <= MAX_BYTES


def test_a_card_names_a_product_once_for_its_software_entries() -> None:
    items = [item(cve, version=version) for version in ("1.0", "1.1", "1.2") for cve in ("CVE-2026-1", "CVE-2026-2")]
    texts = body(card("alert", Report(SCOPE, None, UNTIL, items, {"P1": 6}, []), "https://radar.example"))
    assert texts[0] == "BG Alpha: 6 new P1 findings"
    assert texts[4] == (
        "**Widget (Ubuntu Linux 24.04)** · 2 CVEs · update to 2.0 · 3 software entries, 3 versions"
        " — [open](https://radar.example/findings?site=bga&q=Widget)"
    )
    assert len(texts) == 6


def test_the_webhook_setting() -> None:
    settings = make_settings(database_url="postgresql+psycopg://x:y@localhost/none")
    assert ready(settings) == "no Teams webhook is configured (RADAR_TEAMS_WEBHOOK_FILE)"
    with_hook = settings.model_copy(update={"teams_webhook": SecretStr("https://prod-1.westeurope.logic.azure.com/w")})
    assert ready(with_hook) is None
    assert "webhook" not in json.dumps(sample_card(with_hook)) or "logic.azure.com" not in json.dumps(
        sample_card(with_hook)
    )
    with pytest.raises(ValidationError, match="https URL"):
        make_settings(database_url="postgresql+psycopg://x:y@localhost/none", teams_webhook="http://hook.example/x")

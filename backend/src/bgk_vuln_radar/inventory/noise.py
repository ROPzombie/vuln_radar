"""Noise filters: kinds of software Rapid7 reports that a site leaves out of matching.

Rapid7 classifies software by type and family (``Software.type`` and ``family``),
Microsoft Store apps as "Application Management" / "Intune Store App". A site's
filter names kinds by type, and by family where that narrows the type; software
Rapid7 gives no type is named by its family alone. On BGK's sites (2026-10-27)
405 Store apps brought 5 findings: by default they are left out, as are browser
add-ons. Filtered entries stay in the site's software, marked; the matching
leaves them out (their findings resolve) and the Mapping review does not ask
about their names.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping


def filtered(kind: str, family: str, noise: Iterable[Mapping[str, str]]) -> bool:
    """Whether software of Rapid7's type ``kind`` and ``family`` is left out by the filter ``noise``."""
    return any(
        item.get("type", "") == kind and item.get("family", "") in ("", family) and (kind or item.get("family"))
        for item in noise
    )

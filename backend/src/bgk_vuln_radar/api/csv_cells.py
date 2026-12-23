"""Cells of the CSV exports: written for Excel in German, and never a formula."""

from __future__ import annotations

from datetime import date, datetime

from bgk_vuln_radar.notify.report import LOCAL_TIME

#: What a spreadsheet would take for a formula in a cell (OWASP: CSV injection); titles are untrusted text.
_FORMULA = ("=", "+", "-", "@", "\t", "\r")


def cell(value: object) -> str:
    """A cell for Excel in German: a decimal comma, German time, and no formula from the data."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        return f"{value:.4g}".replace(".", ",")
    if isinstance(value, datetime):
        return value.astimezone(LOCAL_TIME).strftime("%Y-%m-%d %H:%M")
    if isinstance(value, date):
        return value.isoformat()
    text = str(value)
    return "'" + text if text.startswith(_FORMULA) else text

"""A fake of pyR7ivm's InsightVM client for Rapid7's vulnerability content, shaped like the real API.

What the real one does (2026-10-25): it searches by modification and publication date, counts what
matches, and leaves some definitions out of the results while counting them (``_withheld`` here:
retired checks, presumably). A page holding nothing else comes back empty, and pyR7ivm's iterator,
which ``search`` returns, takes that for the end.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any, ClassVar

#: The conditions the feed searches with: noon bounds around Rapid7's midnight dates.
_CONDITION = re.compile(r"^(modified|published) ([<>]) (\d{4}-\d\d-\d\d)T12:00:00Z$")


def _matches(record: dict[str, Any], expression: str) -> bool:
    for condition in expression.split(" && "):
        found = _CONDITION.match(condition)
        assert found is not None, condition
        name, operator, noon = found.groups()
        day = str(record.get(name) or "")[:10]
        # "> the noon before the first day" and "< the noon of the last day", for midnight dates
        if not day or (operator == ">" and day <= noon) or (operator == "<" and day > noon):
            return False
    return True


class FakeResponse:
    def __init__(self, body: dict[str, Any]) -> None:
        self._body = body

    def json(self) -> dict[str, Any]:
        return self._body


class FakeInsightVM:
    records: ClassVar[list[Any]] = []
    calls: ClassVar[list[str]] = []

    @classmethod
    def reset(cls, records: list[Any]) -> None:
        cls.records = records
        cls.calls.clear()

    def __init__(self, api_key: str, region: str, **identity: str) -> None:
        self.calls.append(f"key {api_key} {region} {identity['product']}")
        self.vulnerabilities = self

    def _request(
        self, method: str, path: str, *, params: dict[str, Any], json: dict[str, Any], idempotent: bool
    ) -> FakeResponse:
        assert (method, path, params.get("sort"), idempotent) == (
            "POST",
            "v4/integration/vulnerabilities",
            "id,ASC",
            True,
        )
        expression = json.get("vulnerability")
        self.calls.append(f"page {params['page']} of {params['size']}: {expression}")
        matches = sorted(
            (r for r in self.records if expression is None or _matches(r, expression)), key=lambda r: str(r.get("id"))
        )
        number, size = params["page"], params["size"]
        delivered = [r for r in matches[number * size : (number + 1) * size] if not r.get("_withheld")]
        return FakeResponse({"data": delivered, "metadata": {"totalResources": len(matches)}})

    def search(self, vulnerability: str | None = None, *, size: int = 500) -> Iterator[Any]:
        """pyR7ivm's iterator: page after page, until one comes back empty."""
        self.calls.append(f"walk: {vulnerability}")
        number = 0
        while True:
            body = self._request(
                "POST",
                "v4/integration/vulnerabilities",
                params={"page": number, "size": size, "sort": "id,ASC"},
                json={"vulnerability": vulnerability} if vulnerability else {},
                idempotent=True,
            ).json()
            if not body["data"]:
                return
            yield from body["data"]
            number += 1

    def close(self) -> None:
        self.calls.append("close")

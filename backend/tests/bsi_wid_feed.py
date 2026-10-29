"""BSI's WID advisories, shaped like the real CSAF documents (checked 2026-10-27), and a fake server for them."""

from __future__ import annotations

from typing import Any

import httpx


def ranged(name: str, product_id: str) -> dict[str, Any]:
    return {"category": "product_version_range", "name": name, "product": {"name": name, "product_id": product_id}}


def csaf(
    number: int,
    products: list[dict[str, Any]],
    affected: dict[str, list[str]],
    *,
    title: str = "Securepoint UTM: Schwachstelle ermöglicht Codeausführung",
    severity: str = "hoch",
) -> dict[str, Any]:
    """An advisory: its product tree, and the products each CVE affects (BSI states "known affected" only)."""
    return {
        "document": {
            "title": title,
            "aggregate_severity": {"text": severity},
            "lang": "de-DE",
            "notes": [
                {"category": "legal_disclaimer", "text": "Das BSI ist als Anbieter ..."},
                {"category": "description", "title": "Produktbeschreibung", "text": "Eine Firewall."},
                {"category": "summary", "title": "Angriff", "text": "Ein entfernter Angreifer kann Code ausführen."},
            ],
            "tracking": {
                "id": f"WID-SEC-W-2026-{number}",
                "initial_release_date": "2026-10-20T22:00:00.000+00:00",
                "current_release_date": "2026-10-26T23:00:00.000+00:00",
                "status": "final",
                "version": "1",
            },
        },
        "product_tree": {"branches": products},
        "vulnerabilities": [
            {"cve": cve, "title": cve, "product_status": {"known_affected": ids}} for cve, ids in affected.items()
        ],
    }


SECUREPOINT = {
    "category": "vendor",
    "name": "Securepoint",
    "branches": [
        {
            "category": "product_name",
            "name": "UTM",
            "branches": [
                ranged("<14.1.9.2", "T050001"),
                {
                    "category": "product_version",
                    "name": "14.1.9.2",
                    "product": {"name": "Securepoint UTM 14.1.9.2", "product_id": "T050001-fixed"},
                },
                ranged("<12.8.7", "T050002"),  # an older branch
            ],
        }
    ],
}
DELL = {
    "category": "vendor",
    "name": "Dell",
    "branches": [
        {
            "category": "product_name",
            "name": "Secure Connect Gateway",
            "branches": [ranged("Appliance <5.32.00.18", "T060001")],
        }
    ],
}
OPEN_SOURCE = {
    "category": "vendor",
    "name": "Open Source",
    "branches": [{"category": "product_name", "name": "xz", "branches": [ranged("<=5.8.2", "T070001")]}],
}
DEBIAN = {  # without versions: says nothing about one
    "category": "vendor",
    "name": "Debian",
    "branches": [
        {
            "category": "product_name",
            "name": "Debian Linux",
            "product": {"name": "Debian Linux", "product_id": "2951", "product_identification_helper": {"cpe": "x"}},
        }
    ],
}


class FakeBsi:
    """BSI's CSAF directory: ``changes.csv`` (with an ETag) and the documents; ``fail`` answers paths with a status."""

    def __init__(self, documents: dict[str, tuple[str, dict[str, Any]]]) -> None:
        #: path → (changed, document)
        self.documents = documents
        self.fail: dict[str, int] = {}
        self.requests: list[str] = []

    @property
    def etag(self) -> str:
        return f'"{len(self.documents)}-{max(changed for changed, _ in self.documents.values())}"'

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/.well-known/csaf/white/")
        self.requests.append(path)
        if path == "changes.csv":
            if request.headers.get("if-none-match") == self.etag:
                return httpx.Response(304)
            listed = sorted(((changed, name) for name, (changed, _) in self.documents.items()), reverse=True)
            body = "\n".join(f'"{name}","{changed}"' for changed, name in listed) + '\n"../evil.json","x"\n'
            return httpx.Response(200, content=body.encode(), headers={"ETag": self.etag})
        if path in self.fail:
            return httpx.Response(self.fail[path])
        if path not in self.documents:
            return httpx.Response(404)
        return httpx.Response(200, json=self.documents[path][1])

"""A fake CVE List V5 on GitHub, and records and archives to serve from it."""

from __future__ import annotations

import io
import json
import zipfile
from datetime import date
from typing import Any

import httpx

PREFIX = "https://github.com/CVEProject/cvelistV5/releases/download/"
TODAY = date(2026, 10, 25)
EOD = 24


def tag(day: date, hour: int) -> str:
    return f"cve_{day}_at_end_of_day" if hour == EOD else f"cve_{day}_{hour:02d}00Z"


def release(day: date, hour: int) -> dict[str, Any]:
    name = f"{day}_delta_CVEs_at_end_of_day.zip" if hour == EOD else f"{day}_delta_CVEs_at_{hour:02d}00Z.zip"
    base = f"{PREFIX}{tag(day, hour)}/"
    return {
        "tag_name": tag(day, hour),
        "assets": [
            {"name": name, "browser_download_url": base + name},
            {"name": f"{day}_all_CVEs_at_midnight.zip.zip", "browser_download_url": f"{base}{day}_baseline.zip.zip"},
            {"name": "release_notes.md", "browser_download_url": base + "release_notes.md"},
        ],
    }


def cve(cve_id: str, updated: str = "2026-10-25T01:00:00Z") -> dict[str, Any]:
    return {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.2",
        "cveMetadata": {"cveId": cve_id, "state": "PUBLISHED", "dateUpdated": updated},
        "containers": {"cna": {"descriptions": [{"lang": "en", "value": cve_id}]}},
    }


def zip_bytes(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def delta(*records: dict[str, Any]) -> bytes:
    return zip_bytes({f"deltaCves/{r['cveMetadata']['cveId']}.json": json.dumps(r).encode() for r in records})


def baseline(*records: dict[str, Any]) -> bytes:
    inner = zip_bytes(
        {f"cves/2026/1xxx/{r['cveMetadata']['cveId']}.json": json.dumps(r).encode() for r in records}
        | {"cves/deltaLog.json": b"[]"}
    )
    return zip_bytes({"cves.zip": inner})


class FakeGitHub:
    """The release list on api.github.com, assets via github.com → release-assets."""

    def __init__(self, releases: list[dict[str, Any]]) -> None:
        self.releases = releases  # newest first, as GitHub lists them
        self.files: dict[str, bytes] = {}
        self.requests: list[httpx.Request] = []

    @property
    def etag(self) -> str:
        return f'"{len(self.releases)}"'

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.host == "api.github.com":
            if request.headers.get("if-none-match") == self.etag:
                return httpx.Response(304)
            return httpx.Response(200, json=self.releases, headers={"ETag": self.etag})
        if request.url.host == "github.com":
            return httpx.Response(
                302, headers={"Location": f"https://release-assets.githubusercontent.com{request.url.path}"}
            )
        data = self.files.get(f"https://github.com{request.url.path}")
        return httpx.Response(200, content=data) if data is not None else httpx.Response(404)

    def serve(self, day: date, hour: int, content: bytes, *, kind: str = "delta") -> None:
        assets = release(day, hour)["assets"]
        self.files[assets[0 if kind == "delta" else 1]["browser_download_url"]] = content

    def downloaded(self) -> list[str]:
        return [r.url.path.rsplit("/", 1)[-1] for r in self.requests if r.url.host == "github.com"]

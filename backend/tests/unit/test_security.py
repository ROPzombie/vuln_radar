from __future__ import annotations

from datetime import UTC, datetime

import pyotp
import pytest
from hypothesis import given
from hypothesis import strategies as st

from bgk_vuln_radar.core.crypto import InvalidToken, SecretBox
from bgk_vuln_radar.core.security import (
    hash_password,
    hash_token,
    new_token,
    new_totp_secret,
    password_needs_rehash,
    safe_next_path,
    tokens_equal,
    verify_password,
    verify_totp,
)

NOW = 1_790_000_000.0  # a fixed point in time; TOTP steps are 30 s


def test_tokens_are_random_and_stored_as_sha256() -> None:
    a, b = new_token(), new_token()
    assert a != b and len(a) >= 43
    assert len(hash_token(a)) == 64 and hash_token(a) == hash_token(a) != hash_token(b)
    assert tokens_equal(a, a) and not tokens_equal(a, b)


def test_password_hashing() -> None:
    stored = hash_password("correct horse battery staple")
    assert stored.startswith("$argon2id$")
    assert verify_password(stored, "correct horse battery staple")
    assert not verify_password(stored, "Correct horse battery staple")
    assert not verify_password(None, "anything")  # no account: never true
    assert not verify_password("not-a-hash", "anything")
    assert not password_needs_rehash(stored)


def test_totp_code_is_accepted_once() -> None:
    secret = new_totp_secret()
    totp = pyotp.TOTP(secret)
    code = totp.at(NOW)
    step = verify_totp(secret, code, last_step=None, now=NOW)
    assert step == totp.timecode(datetime.fromtimestamp(NOW, UTC))
    assert verify_totp(secret, code, last_step=step, now=NOW) is None, "replay must fail"


def test_totp_tolerates_one_step_of_drift_only() -> None:
    secret = new_totp_secret()
    totp = pyotp.TOTP(secret)
    assert verify_totp(secret, totp.at(NOW - 30), last_step=None, now=NOW) is not None
    assert verify_totp(secret, totp.at(NOW + 30), last_step=None, now=NOW) is not None
    assert verify_totp(secret, totp.at(NOW - 90), last_step=None, now=NOW) is None


@pytest.mark.parametrize("code", ["", "12345", "1234567", "abcdef", "12 345"])
def test_totp_rejects_malformed_codes(code: str) -> None:
    assert verify_totp(new_totp_secret(), code, last_step=None, now=NOW) is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("/findings?site=bga", "/findings?site=bga"),
        ("/", "/"),
        (None, "/"),
        ("", "/"),
        ("//evil.example/path", "/"),
        ("/\\evil.example", "/"),
        ("https://evil.example/", "/"),
        ("javascript:alert(1)", "/"),
        ("/ok\r\nSet-Cookie: x=y", "/"),
    ],
)
def test_safe_next_path(value: str | None, expected: str) -> None:
    assert safe_next_path(value) == expected


@given(st.text(max_size=600))
def test_safe_next_path_never_leaves_the_site(value: str) -> None:
    result = safe_next_path(value)
    assert result.startswith("/")
    assert not result.startswith("//")
    assert "\\" not in result
    assert all(ord(ch) >= 0x20 and ord(ch) != 0x7F for ch in result)


def test_secret_box_round_trip_and_separation() -> None:
    box = SecretBox("k" * 40, "totp")
    token = box.encrypt("JBSWY3DPEHPK3PXP")
    assert token != "JBSWY3DPEHPK3PXP"
    assert box.decrypt(token) == "JBSWY3DPEHPK3PXP"
    with pytest.raises(InvalidToken):
        SecretBox("k" * 40, "webhooks").decrypt(token)  # other purpose, other key
    with pytest.raises(InvalidToken):
        SecretBox("j" * 40, "totp").decrypt(token)  # other app secret
    with pytest.raises(InvalidToken):
        box.decrypt(token[:-4] + "AAAA")  # tampered


def test_httpx_does_not_log_request_urls() -> None:
    """The Teams webhook's URL carries its signature: httpx's per-request INFO line would leak it (2026-10-29)."""
    import logging

    from bgk_vuln_radar.core.logging import configure_logging

    configure_logging("INFO", json=False)
    assert not logging.getLogger("httpx").isEnabledFor(logging.INFO)
    assert logging.getLogger("httpx").isEnabledFor(logging.WARNING)


def test_nul_in_the_query_string_or_path_is_refused_before_the_database() -> None:
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route
    from starlette.testclient import TestClient

    from bgk_vuln_radar.api.middleware import NoNulMiddleware

    def search(request: Request) -> PlainTextResponse:
        return PlainTextResponse(request.query_params.get("q", ""))

    app = Starlette(routes=[Route("/search", search)])
    app.add_middleware(NoNulMiddleware)
    client = TestClient(app)
    assert client.get("/search", params={"q": "netscaler"}).text == "netscaler"
    assert client.get("/search?q=%27%22%00%3Cscript%3E").status_code == 400
    assert client.get("/sea%00rch").status_code == 400


def test_nul_in_a_request_body_is_a_validation_error() -> None:
    from pydantic import ValidationError

    from bgk_vuln_radar.schemas.common import RequestModel

    class Body(RequestModel):
        name: str
        tags: list[str]

    assert Body.model_validate({"name": "ok", "tags": ["a"]}).name == "ok"
    with pytest.raises(ValidationError, match="NUL"):
        Body.model_validate({"name": "a\x00b", "tags": []})
    with pytest.raises(ValidationError, match="NUL"):
        Body.model_validate({"name": "ok", "tags": ["a\x00"]})

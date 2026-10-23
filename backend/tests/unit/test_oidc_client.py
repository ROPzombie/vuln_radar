from __future__ import annotations

import time
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from joserfc import jwt
from joserfc.jwk import OctKey, RSAKey
from pydantic import SecretStr

from bgk_vuln_radar.auth.oidc import OidcClient, OidcError, pkce_challenge

from conftest import make_settings
from fake_idp import CLIENT_ID, CLIENT_SECRET, ISSUER, FakeIdP

SETTINGS = make_settings(oidc_issuer=ISSUER, oidc_client_id=CLIENT_ID, oidc_client_secret=SecretStr(CLIENT_SECRET))


@pytest.fixture
def idp() -> FakeIdP:
    return FakeIdP()


@pytest.fixture
def oidc(idp: FakeIdP) -> OidcClient:
    return OidcClient(SETTINGS, httpx.AsyncClient(transport=idp.transport()))


async def test_authorization_url_carries_pkce_state_and_nonce(oidc: OidcClient) -> None:
    url = await oidc.authorization_url(state="st", nonce="nn", code_verifier="v" * 64)
    parts = urlsplit(url)
    query = {k: v[0] for k, v in parse_qs(parts.query).items()}
    assert url.startswith(f"{ISSUER}/protocol/openid-connect/auth?")
    assert query == {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": "https://radar.test/api/auth/oidc/callback",
        "scope": "openid profile email",
        "state": "st",
        "nonce": "nn",
        "code_challenge": pkce_challenge("v" * 64),
        "code_challenge_method": "S256",
    }


async def test_issuer_in_discovery_must_match(idp: FakeIdP, oidc: OidcClient) -> None:
    idp.discovery_issuer = "https://evil.example/realms/bgk"
    with pytest.raises(OidcError, match="does not match"):
        await oidc.metadata()


async def test_full_code_exchange_and_validation(idp: FakeIdP, oidc: OidcClient) -> None:
    verifier = "v" * 64
    url = await oidc.authorization_url(state="st", nonce="nonce-1", code_verifier=verifier)
    code, state = idp.authorize(url, {"sub": "user-1", "name": "Erika"})
    tokens = await oidc.exchange_code(code, verifier)
    claims = await oidc.validate_id_token(tokens["id_token"], nonce="nonce-1")
    assert (state, claims["sub"], claims["name"]) == ("st", "user-1", "Erika")


async def test_code_exchange_fails_with_wrong_verifier(idp: FakeIdP, oidc: OidcClient) -> None:
    url = await oidc.authorization_url(state="st", nonce="n", code_verifier="v" * 64)
    code, _ = idp.authorize(url, {"sub": "user-1"})
    with pytest.raises(OidcError, match="400"):
        await oidc.exchange_code(code, "w" * 64)


@pytest.mark.parametrize(
    "overrides",
    [
        {"nonce": "someone-elses"},
        {"aud": "another-client"},
        {"iss": "https://evil.example"},
        {"exp": int(time.time()) - 3600},
        {"aud": [CLIENT_ID, "another-client"]},  # several audiences need azp
    ],
)
async def test_id_token_claims_are_enforced(idp: FakeIdP, oidc: OidcClient, overrides: dict[str, object]) -> None:
    idp.overrides = overrides
    with pytest.raises(OidcError):
        await oidc.validate_id_token(idp.id_token({"sub": "user-1"}, nonce="n"), nonce="n")


async def test_id_token_signed_by_a_foreign_key_is_rejected(idp: FakeIdP, oidc: OidcClient) -> None:
    idp.signing_key = RSAKey.generate_key(2048, parameters={"kid": "k1"}, private=True)  # same kid, other key
    with pytest.raises(OidcError, match="BadSignature"):
        await oidc.validate_id_token(idp.id_token({"sub": "user-1"}, nonce="n"), nonce="n")


@pytest.mark.filterwarnings("ignore:Key size should be")  # the short test secret, on purpose
async def test_hmac_token_signed_with_the_client_secret_is_rejected(oidc: OidcClient) -> None:
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": CLIENT_ID, "sub": "x", "iat": now, "exp": now + 60, "nonce": "n"}
    forged = jwt.encode({"alg": "HS256"}, claims, OctKey.import_key(CLIENT_SECRET))
    with pytest.raises(OidcError):
        await oidc.validate_id_token(forged, nonce="n")


async def test_key_rotation_refreshes_the_key_set_once(idp: FakeIdP, oidc: OidcClient) -> None:
    await oidc.validate_id_token(idp.id_token({"sub": "u"}, nonce="n"), nonce="n")
    assert idp.jwks_requests == 1
    rotated = RSAKey.generate_key(2048, parameters={"kid": "k2"}, private=True)
    idp.signing_key = rotated
    idp.published = [idp.key, rotated]
    claims = await oidc.validate_id_token(idp.id_token({"sub": "u"}, nonce="n"), nonce="n")
    assert claims["sub"] == "u" and idp.jwks_requests == 2

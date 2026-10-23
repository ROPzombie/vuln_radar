"""A minimal OpenID provider for tests: discovery, JWKS and token endpoint.

It checks what a real provider checks (client authentication, PKCE verifier,
redirect URI, single-use codes) and signs ID tokens with its own RSA key.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
from joserfc import jwt
from joserfc.jwk import RSAKey

ISSUER = "https://idp.test/realms/bgk"
CLIENT_ID = "radar"
CLIENT_SECRET = "s3cret"
PREFIX = "/realms/bgk"


class FakeIdP:
    def __init__(self) -> None:
        self.key = RSAKey.generate_key(2048, parameters={"kid": "k1", "use": "sig"}, private=True)
        #: Key used to sign ID tokens; swap it to simulate rotation or forgery.
        self.signing_key = self.key
        #: Keys published at the JWKS endpoint.
        self.published = [self.key]
        self.discovery_issuer = ISSUER
        #: Claims forced into every ID token, e.g. {"nonce": "wrong"}.
        self.overrides: dict[str, Any] = {}
        self.codes: dict[str, dict[str, Any]] = {}
        self.jwks_requests = 0

    def routes(self) -> dict[str, Callable[[httpx.Request], httpx.Response]]:
        return {
            f"{PREFIX}/.well-known/openid-configuration": self._discovery,
            f"{PREFIX}/protocol/openid-connect/certs": self._jwks,
            f"{PREFIX}/protocol/openid-connect/token": self._token,
        }

    def transport(self) -> httpx.MockTransport:
        routes = self.routes()
        return httpx.MockTransport(lambda r: routes.get(r.url.path, lambda _: httpx.Response(404))(r))

    def _discovery(self, request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "issuer": self.discovery_issuer,
                "authorization_endpoint": f"{ISSUER}/protocol/openid-connect/auth",
                "token_endpoint": f"{ISSUER}/protocol/openid-connect/token",
                "jwks_uri": f"{ISSUER}/protocol/openid-connect/certs",
            },
        )

    def _jwks(self, request: httpx.Request) -> httpx.Response:
        self.jwks_requests += 1
        return httpx.Response(200, json={"keys": [key.as_dict(private=False) for key in self.published]})

    def authorize(self, authorization_url: str, claims: dict[str, Any]) -> tuple[str, str]:
        """What the IdP does when the user signs in: returns (code, state) for the callback."""
        query = {k: v[0] for k, v in parse_qs(urlsplit(authorization_url).query).items()}
        assert query["response_type"] == "code" and query["code_challenge_method"] == "S256"
        code = secrets.token_urlsafe(16)
        self.codes[code] = {
            "nonce": query["nonce"],
            "challenge": query["code_challenge"],
            "redirect_uri": query["redirect_uri"],
            "claims": claims,
        }
        return code, query["state"]

    def id_token(self, claims: dict[str, Any], nonce: str | None) -> str:
        now = int(time.time())
        payload = {"iss": ISSUER, "aud": CLIENT_ID, "iat": now, "exp": now + 300, **claims}
        if nonce is not None:
            payload["nonce"] = nonce
        payload.update(self.overrides)
        return jwt.encode({"alg": "RS256", "kid": self.signing_key.kid}, payload, self.signing_key)

    def _token(self, request: httpx.Request) -> httpx.Response:
        expected = "Basic " + base64.b64encode(f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()
        if request.headers.get("authorization") != expected:
            return httpx.Response(401, json={"error": "invalid_client"})
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        grant = self.codes.pop(form.get("code", ""), None)
        if grant is None:
            return httpx.Response(400, json={"error": "invalid_grant"})
        digest = hashlib.sha256(form.get("code_verifier", "").encode()).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        if challenge != grant["challenge"] or form.get("redirect_uri") != grant["redirect_uri"]:
            return httpx.Response(400, json={"error": "invalid_grant"})
        return httpx.Response(
            200,
            json={
                "access_token": "opaque",
                "token_type": "Bearer",
                "id_token": self.id_token(grant["claims"], grant["nonce"]),
            },
        )

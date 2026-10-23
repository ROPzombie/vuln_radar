"""OpenID Connect authorization code flow with PKCE, run entirely on the server.

The browser only sees the redirect to the identity provider and, afterwards,
our own session cookie. Tokens from the IdP stay in this process and are
dropped once the ID token is validated; nothing is stored in the browser.

Works with any OIDC provider that publishes discovery metadata, such as
Microsoft Entra ID, AD FS (2016 and later) or Keycloak.
"""

from __future__ import annotations

import base64
import hashlib
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
from joserfc import jwt
from joserfc.errors import InvalidKeyIdError, JoseError
from joserfc.jwk import KeySet

from bgk_vuln_radar.core.settings import Settings

#: Discovery metadata and signing keys are re-read after this many seconds.
CACHE_SECONDS = 3600
#: Clock skew tolerated between this host and the IdP.
LEEWAY_SECONDS = 60


class OidcError(Exception):
    """The login cannot be completed. The message is for the log, not for the user."""


@dataclass(frozen=True, slots=True)
class ProviderMetadata:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str


def pkce_challenge(code_verifier: str) -> str:
    """S256 code challenge (RFC 7636)."""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


class OidcClient:
    """Talks to one IdP, configured by the ``oidc_*`` settings."""

    def __init__(self, settings: Settings, http: httpx.AsyncClient, *, clock: Callable[[], float] = time.time) -> None:
        if not (settings.oidc_issuer and settings.oidc_client_id and settings.oidc_client_secret):
            raise ValueError("OIDC is not configured")
        self._settings = settings
        self._issuer = settings.oidc_issuer
        self._client_id = settings.oidc_client_id
        self._client_secret = settings.oidc_client_secret.get_secret_value()
        self._http = http
        self._clock = clock
        self._metadata: tuple[float, ProviderMetadata] | None = None
        self._keys: tuple[float, KeySet] | None = None

    def _check_endpoint(self, url: object, name: str) -> str:
        if not isinstance(url, str):
            raise OidcError(f"discovery document has no {name}")
        if urlsplit(url).scheme != "https" and self._settings.is_production:
            raise OidcError(f"{name} {url!r} does not use https")
        return url

    async def _get_json(self, url: str) -> dict[str, Any]:
        try:
            response = await self._http.get(url, headers={"Accept": "application/json"})
        except httpx.HTTPError as exc:
            raise OidcError(f"GET {url} failed: {exc!r}") from exc
        if response.status_code != 200:
            raise OidcError(f"GET {url} answered {response.status_code}")
        try:
            body = response.json()
        except ValueError as exc:
            raise OidcError(f"GET {url} did not return JSON") from exc
        if not isinstance(body, dict):
            raise OidcError(f"GET {url} did not return a JSON object")
        return body

    async def metadata(self) -> ProviderMetadata:
        """Discovery metadata of the IdP, cached for :data:`CACHE_SECONDS`."""
        now = self._clock()
        if self._metadata and now - self._metadata[0] < CACHE_SECONDS:
            return self._metadata[1]
        doc = await self._get_json(f"{self._issuer.rstrip('/')}/.well-known/openid-configuration")
        # OIDC Discovery 1.0, section 4.3: the issuer must match exactly.
        if doc.get("issuer") != self._issuer:
            raise OidcError(f"discovery issuer {doc.get('issuer')!r} does not match {self._issuer!r}")
        meta = ProviderMetadata(
            issuer=self._issuer,
            authorization_endpoint=self._check_endpoint(doc.get("authorization_endpoint"), "authorization_endpoint"),
            token_endpoint=self._check_endpoint(doc.get("token_endpoint"), "token_endpoint"),
            jwks_uri=self._check_endpoint(doc.get("jwks_uri"), "jwks_uri"),
        )
        self._metadata = (now, meta)
        return meta

    async def _signing_keys(self, *, refresh: bool = False) -> KeySet:
        now = self._clock()
        if not refresh and self._keys and now - self._keys[0] < CACHE_SECONDS:
            return self._keys[1]
        meta = await self.metadata()
        try:
            keys = KeySet.import_key_set(await self._get_json(meta.jwks_uri))  # type: ignore[arg-type]
        except (JoseError, ValueError, TypeError) as exc:
            raise OidcError(f"unusable JWKS at {meta.jwks_uri}: {exc}") from exc
        self._keys = (now, keys)
        return keys

    async def authorization_url(self, *, state: str, nonce: str, code_verifier: str) -> str:
        meta = await self.metadata()
        params = {
            "response_type": "code",
            "client_id": self._client_id,
            "redirect_uri": self._settings.oidc_redirect_uri,
            "scope": self._settings.oidc_scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": pkce_challenge(code_verifier),
            "code_challenge_method": "S256",
        }
        return str(httpx.URL(meta.authorization_endpoint).copy_merge_params(params))

    async def exchange_code(self, code: str, code_verifier: str) -> dict[str, Any]:
        """Redeem the authorization code at the token endpoint."""
        meta = await self.metadata()
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self._settings.oidc_redirect_uri,
            "code_verifier": code_verifier,
        }
        headers = {"Accept": "application/json"}
        basic = self._settings.oidc_token_auth == "client_secret_basic"  # noqa: S105 - a method name, not a secret
        try:
            if basic:
                # RFC 6749, section 2.3.1: both parts are form-urlencoded first.
                auth = httpx.BasicAuth(quote(self._client_id, safe=""), quote(self._client_secret, safe=""))
                response = await self._http.post(meta.token_endpoint, data=data, auth=auth, headers=headers)
            else:
                data |= {"client_id": self._client_id, "client_secret": self._client_secret}
                response = await self._http.post(meta.token_endpoint, data=data, headers=headers)
        except httpx.HTTPError as exc:
            raise OidcError(f"token request failed: {exc!r}") from exc
        if response.status_code != 200:
            # The body may carry error/error_description; never the user's tokens.
            raise OidcError(f"token endpoint answered {response.status_code}: {response.text[:300]!r}")
        try:
            body = response.json()
        except ValueError as exc:
            raise OidcError("token endpoint did not return JSON") from exc
        if not isinstance(body, dict) or not isinstance(body.get("id_token"), str):
            raise OidcError("token response has no id_token")
        return body

    async def validate_id_token(self, id_token: str, *, nonce: str) -> dict[str, Any]:
        """Verify signature and claims (OIDC Core 1.0, section 3.1.3.7).

        Returns:
            The token's claims.
        """
        meta = await self.metadata()
        algorithms = self._settings.oidc_algorithms
        try:
            try:
                token = jwt.decode(id_token, await self._signing_keys(), algorithms=algorithms)
            except InvalidKeyIdError:
                # The IdP may have rotated its keys since we cached them.
                token = jwt.decode(id_token, await self._signing_keys(refresh=True), algorithms=algorithms)
            jwt.JWTClaimsRegistry(
                now=int(self._clock()),
                leeway=LEEWAY_SECONDS,
                iss={"essential": True, "value": meta.issuer},
                aud={"essential": True, "value": self._client_id},
                sub={"essential": True},
                exp={"essential": True},
                iat={"essential": True},
                nonce={"essential": True, "value": nonce},
            ).validate(token.claims)
        except JoseError as exc:
            raise OidcError(f"ID token rejected: {type(exc).__name__}: {exc}") from exc

        claims = dict(token.claims)
        audiences = claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]
        if len(audiences) > 1 and claims.get("azp") != self._client_id:
            raise OidcError("ID token has several audiences but azp is not this client")
        if not isinstance(claims.get("sub"), str) or not claims["sub"]:
            raise OidcError("ID token has no usable sub claim")
        return claims

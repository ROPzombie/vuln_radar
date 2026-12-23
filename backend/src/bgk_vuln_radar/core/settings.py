"""Runtime settings, read from ``RADAR_*`` environment variables.

Secrets never come from plain environment variables in production. Each secret
setting is read from the file named by ``RADAR_<NAME>_FILE`` (a Docker secret
under ``/run/secrets/``), so it does not show up in ``docker inspect`` or in
the environment of child processes. ``.env.example`` documents every setting.

Lists and mappings are given as JSON, for example
``RADAR_EXTRA_ORIGINS='["https://dcvmcp01:4444"]'``.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal, Self
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, ValidationInfo, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL, make_url

from bgk_vuln_radar import __version__

#: Settings that hold secrets. Each one can be read from ``RADAR_<NAME>_FILE``.
SECRET_SETTINGS = (
    "database_url",
    "db_password",
    "app_secret_key",
    "oidc_client_secret",
    "rapid7_api_key",
    "github_token",
    "nvd_api_key",
    "smtp_password",
    "teams_webhook",
)

_SLUG = r"[a-z0-9][a-z0-9-]{1,39}"
_GROUP_GRANT = re.compile(rf"^(admin|site:{_SLUG}:(viewer|analyst|owner)|team:{_SLUG}:{_SLUG}:(viewer|analyst))$")
_SQL_IDENTIFIER = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


class SettingsError(RuntimeError):
    """The settings are incomplete or unsafe; the process refuses to start."""


def _origin(value: str, *, allow_http: bool) -> str:
    """Normalise ``value`` to ``scheme://host[:port]`` and reject anything else."""
    parts = urlsplit(value.strip())
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ValueError(f"{value!r} is not an absolute URL")
    if parts.scheme == "http" and not allow_http:
        raise ValueError(f"{value!r} must use https")
    if parts.path not in ("", "/") or parts.query or parts.fragment or parts.username:
        raise ValueError(f"{value!r} must be an origin (scheme://host[:port]) without path or credentials")
    host = parts.hostname.lower()
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    # Browsers leave the default port out of the Origin header: so must we.
    port = "" if parts.port in (None, {"https": 443, "http": 80}[parts.scheme]) else f":{parts.port}"
    return f"{parts.scheme}://{host}{port}"


class Settings(BaseSettings):
    """All runtime settings. Construct through :func:`load_settings`."""

    model_config = SettingsConfigDict(env_prefix="RADAR_", extra="ignore", frozen=True)

    environment: Literal["production", "development", "test"] = "production"
    #: Origin of the host itself, e.g. ``https://dcvmcp01.bgk-it.de:4444`` (docker-compose.yml
    #: builds it from RADAR_HOSTNAME and TLS_PUBLIC_PORT).
    host_origin: str | None = None
    #: Origin users open in the browser, e.g. a NetScaler name. Defaults to ``host_origin``.
    #: Sign-in redirects and setup links point here.
    public_url: str
    #: Further origins the UI may be opened under.
    extra_origins: list[str] = Field(default_factory=list)
    #: Peers whose X-Forwarded-For header uvicorn trusts: the TLS proxy only.
    forwarded_allow_ips: str = "127.0.0.1"

    #: Full SQLAlchemy URL; meant for development and tests. Production sets the parts below.
    database_url: SecretStr | None = None
    db_host: str = "db"
    db_port: int = 5432
    db_name: str = "radar"
    db_user: str = "radar_app"
    db_password: SecretStr | None = None
    db_pool_size: int = Field(default=10, ge=1, le=100)
    #: Role the api and workers connect as. ``migrate`` grants it table access.
    db_app_role: str = "radar_app"

    #: Random key material (at least 32 characters). Encrypts stored TOTP secrets.
    app_secret_key: SecretStr
    session_idle_minutes: int = Field(default=30, ge=5, le=24 * 60)
    session_absolute_hours: int = Field(default=10, ge=1, le=7 * 24)

    #: Local accounts (username, password, TOTP). The standard sign-in without an IdP;
    #: with OIDC, keep it for break-glass admins.
    local_login_enabled: bool = True
    oidc_issuer: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: SecretStr | None = None
    oidc_scopes: str = "openid profile email"
    #: ID token claim holding group names or app roles (Entra ID app roles: ``roles``).
    oidc_groups_claim: str = "groups"
    #: IdP group -> ``admin``, ``site:<slug>:<viewer|analyst|owner>`` or ``team:<site>:<team>:<viewer|analyst>``.
    oidc_group_map: dict[str, str] = Field(default_factory=dict)
    oidc_algorithms: list[str] = Field(default_factory=lambda: ["RS256", "PS256", "ES256"])
    oidc_token_auth: Literal["client_secret_basic", "client_secret_post"] = "client_secret_basic"  # noqa: S105 - a method name, not a secret

    #: Rapid7 Bulk Export (worker-egress only): an organisation key or a platform
    #: administrator's user key, since every export covers the whole organisation.
    #: Unset: no Rapid7 import.
    rapid7_api_key: SecretStr | None = None
    rapid7_region: str = "eu"
    #: Where export files wait between worker-egress and the worker (a shared volume).
    rapid7_staging_dir: Path = Path("/var/lib/radar/rapid7")
    #: How long to wait for Rapid7 to finish an export.
    rapid7_export_timeout_seconds: int = Field(default=7200, ge=60)

    #: GitHub access token without any scopes, for api.github.com (CVE List V5 releases):
    #: 5,000 instead of 60 requests per hour, which an egress address shared with other
    #: machines can use up. Optional.
    github_token: SecretStr | None = None
    #: NVD API key, for services.nvd.nist.gov: 50 instead of 5 requests per 30 seconds.
    #: Optional; read by the NVD feed (phase 1).
    nvd_api_key: SecretStr | None = None
    #: The SMTP relay for the digest and the P1 mails (worker-egress sends them); unset: no mail.
    smtp_host: str | None = None
    #: Default: 25, or 465 with ``ssl``.
    smtp_port: int | None = Field(default=None, ge=1, le=65535)
    smtp_security: Literal["starttls", "ssl", "none"] = "starttls"
    #: A CA bundle for the relay's certificate (an internal CA); unset: the system's.
    smtp_ca_file: Path | None = None
    #: Off only for a relay whose certificate cannot be checked; logged as a warning with each batch.
    smtp_verify_tls: bool = True
    #: The name the relay's certificate is checked against, if not the host connected to: a relay reached
    #: by its IP address whose certificate names its domain (``smtp.example.org`` for ``*.example.org``).
    smtp_tls_hostname: str | None = None
    #: Only if the relay wants a login; the password comes from ``RADAR_SMTP_PASSWORD_FILE``.
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    #: The sender, e.g. ``Vulnerability radar <vulnerability-radar@example.org>``.
    mail_from: str | None = None
    #: Changed mail templates (the host's mail-templates folder); a file there replaces the radar's own.
    mail_templates_dir: Path | None = None
    #: Whom a reader of the news mail asks to have it switched off: an address, named in the mail's last
    #: line. Unset: the line says where the reader switches it off themselves.
    mail_contact: str | None = None
    #: When the mail about new announcements of the news board goes out, on weekdays in German time: from
    #: this hour up to that one (``7-18``: 07:00 to 17:59). What comes up outside waits for the next of them.
    news_mail_hours: str = "7-18"
    #: The webhook of a Teams channel's workflow (``RADAR_TEAMS_WEBHOOK_FILE``): P1 cards and the digest for every
    #: site go there (``notify/teams.py``); unset: no cards.
    teams_webhook: SecretStr | None = None
    #: Where worker-egress keeps large feed files while it reads them (the CVE List V5
    #: baseline needs about 1.4 GB); a volume of its own.
    feed_staging_dir: Path = Path("/var/lib/radar/feeds")

    http_user_agent: str = f"bgk-vuln-radar/{__version__}"
    #: Request bodies above this size are refused (uploads have their own limit).
    max_body_bytes: int = Field(default=1_048_576, ge=1024)

    log_level: str = "INFO"
    log_json: bool = True

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @model_validator(mode="before")
    @classmethod
    def _public_url_from_host(cls, data: Any) -> Any:
        if isinstance(data, dict) and not str(data.get("public_url") or "").strip() and data.get("host_origin"):
            return {**data, "public_url": data["host_origin"]}
        return data

    @field_validator(
        "host_origin",
        "oidc_issuer",
        "oidc_client_id",
        "oidc_client_secret",
        "database_url",
        "db_password",
        "rapid7_api_key",
        "github_token",
        "nvd_api_key",
        "smtp_host",
        "smtp_port",
        "smtp_ca_file",
        "smtp_username",
        "smtp_password",
        "smtp_tls_hostname",
        "mail_from",
        "mail_contact",
        "teams_webhook",
        mode="before",
    )
    @classmethod
    def _empty_is_unset(cls, value: object) -> object:
        # docker compose passes unset variables as "" (`${VAR:-}`).
        return None if isinstance(value, str) and not value.strip() else value

    @field_validator("teams_webhook")
    @classmethod
    def _webhook_is_https(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None and urlsplit(value.get_secret_value().strip()).scheme != "https":
            raise ValueError("teams_webhook must be an https URL")
        return SecretStr(value.get_secret_value().strip()) if value is not None else None

    # ``environment`` is declared first, so it is already in ``info.data`` here.
    @field_validator("news_mail_hours", mode="before")
    @classmethod
    def _mail_hours(cls, value: object) -> object:
        text = str(value or "").strip() or "7-18"  # docker compose passes an unset variable as ""
        start, _, end = text.partition("-")
        if not (start.isdigit() and end.isdigit() and 0 <= int(start) < int(end) <= 24):
            raise ValueError("news_mail_hours is FROM-TO in hours of the day, e.g. 7-18")
        return f"{int(start)}-{int(end)}"

    @field_validator("public_url", "host_origin")
    @classmethod
    def _public_origin(cls, value: str | None, info: ValidationInfo) -> str | None:
        if value is None:
            return None
        return _origin(value, allow_http=info.data.get("environment") != "production")

    @field_validator("extra_origins")
    @classmethod
    def _extra_origins(cls, value: list[str], info: ValidationInfo) -> list[str]:
        return [_origin(origin, allow_http=info.data.get("environment") != "production") for origin in value]

    @field_validator("db_app_role", "db_user")
    @classmethod
    def _sql_identifier(cls, value: str) -> str:
        if not _SQL_IDENTIFIER.match(value):
            raise ValueError("must be a lower-case SQL identifier")
        return value

    @field_validator("oidc_group_map")
    @classmethod
    def _group_grants(cls, value: dict[str, str]) -> dict[str, str]:
        bad = {group: grant for group, grant in value.items() if not _GROUP_GRANT.match(grant)}
        if bad:
            raise ValueError(
                "grants must be 'admin', 'site:<slug>:<viewer|analyst|owner>' or "
                f"'team:<site>:<team>:<viewer|analyst>', got {bad}"
            )
        return value

    @field_validator("oidc_algorithms")
    @classmethod
    def _asymmetric_only(cls, value: list[str]) -> list[str]:
        # "none" and the HMAC algorithms would let anyone who knows the client
        # secret (or nothing at all) mint ID tokens.
        allowed = {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
        if not value or not set(value) <= allowed:
            raise ValueError(f"only asymmetric algorithms are allowed: {sorted(allowed)}")
        return value

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if len(self.app_secret_key.get_secret_value()) < 32:
            raise ValueError("app_secret_key must be at least 32 characters of random data")

        oidc_parts = (self.oidc_issuer, self.oidc_client_id, self.oidc_client_secret)
        if any(oidc_parts) and not all(oidc_parts):
            raise ValueError("OIDC needs oidc_issuer, oidc_client_id and oidc_client_secret together")
        if self.oidc_issuer and urlsplit(self.oidc_issuer).scheme != "https" and self.is_production:
            raise ValueError("oidc_issuer must use https")
        if not (self.local_login_enabled or self.oidc_enabled):
            raise ValueError("enable OIDC or the local login, or nobody can sign in")
        if self.database_url is None and self.db_password is None:
            raise ValueError("set db_password (from RADAR_DB_PASSWORD_FILE) or database_url")
        return self

    @property
    def allowed_origins(self) -> frozenset[str]:
        origins = [self.public_url, *self.extra_origins]
        if self.host_origin:
            origins.append(self.host_origin)
        return frozenset(origins)

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer)

    @property
    def oidc_redirect_uri(self) -> str:
        return f"{self.public_url}/api/auth/oidc/callback"

    def _url(self) -> URL:
        if self.database_url is not None:
            return make_url(self.database_url.get_secret_value())
        if self.db_password is None:  # excluded by _consistent
            raise SettingsError("no database password")
        return URL.create(
            "postgresql+psycopg",
            username=self.db_user,
            password=self.db_password.get_secret_value(),
            host=self.db_host,
            port=self.db_port,
            database=self.db_name,
        )

    @property
    def sqlalchemy_url(self) -> str:
        """Connection URL for SQLAlchemy. Contains the password: never log it."""
        return self._url().render_as_string(hide_password=False)

    @property
    def libpq_conninfo(self) -> str:
        """The same connection as a libpq URI, for psycopg (job queue)."""
        return self._url().set(drivername="postgresql").render_as_string(hide_password=False)


def _secrets_from_files(environ: Mapping[str, str]) -> dict[str, str]:
    """Secret values from ``RADAR_<NAME>_FILE`` files. An empty file counts as
    not set (compose needs every declared secret file to exist, e.g. the OIDC
    client secret of a deployment without OIDC)."""
    values = {}
    for name in SECRET_SETTINGS:
        path = environ.get(f"RADAR_{name.upper()}_FILE")
        if path:
            value = Path(path).read_text(encoding="utf-8").strip()
            if value:
                values[name] = value
    return values


def load_settings(**overrides: object) -> Settings:
    """Read settings from the environment and the secret files it points to.

    Args:
        **overrides: Values that win over the environment (tests, CLI options).

    Raises:
        SettingsError: A setting is missing or invalid, or a production secret
            was passed as a plain environment variable.
    """
    try:
        settings = Settings(**{**_secrets_from_files(os.environ), **overrides})  # type: ignore[arg-type]
    except (OSError, ValueError) as exc:  # pydantic's ValidationError is a ValueError
        raise SettingsError(f"invalid settings: {exc}") from exc

    if settings.is_production:
        leaked = sorted(f"RADAR_{n.upper()}" for n in SECRET_SETTINGS if f"RADAR_{n.upper()}" in os.environ)
        if leaked:
            raise SettingsError(f"{', '.join(leaked)}: pass secrets as files (RADAR_<NAME>_FILE), not as variables")
    return settings


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Settings of this process, loaded once."""
    return load_settings()

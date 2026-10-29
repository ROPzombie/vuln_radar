from __future__ import annotations

import pytest
from pydantic import SecretStr

from bgk_vuln_radar.core.settings import SettingsError, load_settings

from conftest import make_settings


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    for name in list(os.environ):
        if name.startswith("RADAR_"):
            monkeypatch.delenv(name)


def _secret_file(tmp_path, name: str, value: str) -> str:  # type: ignore[no-untyped-def]
    path = tmp_path / name
    path.write_text(value + "\n", encoding="utf-8")
    return str(path)


def test_secrets_are_read_from_files(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("RADAR_PUBLIC_URL", "https://radar.example.org")
    monkeypatch.setenv("RADAR_APP_SECRET_KEY_FILE", _secret_file(tmp_path, "key", "k" * 40))
    monkeypatch.setenv("RADAR_DB_PASSWORD_FILE", _secret_file(tmp_path, "db", "p@ss:w/rd%"))
    settings = load_settings()
    assert settings.app_secret_key.get_secret_value() == "k" * 40
    # Special characters in the password survive URL building.
    assert settings.sqlalchemy_url == "postgresql+psycopg://radar_app:p%40ss%3Aw%2Frd%25@db:5432/radar"
    assert settings.libpq_conninfo.startswith("postgresql://radar_app:")


def test_an_empty_secret_file_means_not_set(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("RADAR_PUBLIC_URL", "https://radar.example.org")
    monkeypatch.setenv("RADAR_APP_SECRET_KEY_FILE", _secret_file(tmp_path, "key", "k" * 40))
    monkeypatch.setenv("RADAR_DB_PASSWORD_FILE", _secret_file(tmp_path, "db", "pw"))
    monkeypatch.setenv("RADAR_OIDC_CLIENT_SECRET_FILE", _secret_file(tmp_path, "oidc", ""))
    settings = load_settings()
    assert settings.oidc_client_secret is None and not settings.oidc_enabled


def test_feed_keys_are_read_from_files(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("RADAR_PUBLIC_URL", "https://radar.example.org")
    monkeypatch.setenv("RADAR_APP_SECRET_KEY_FILE", _secret_file(tmp_path, "key", "k" * 40))
    monkeypatch.setenv("RADAR_DB_PASSWORD_FILE", _secret_file(tmp_path, "db", "pw"))
    monkeypatch.setenv("RADAR_NVD_API_KEY_FILE", _secret_file(tmp_path, "nvd", "nvd-key"))
    monkeypatch.setenv("RADAR_GITHUB_TOKEN_FILE", _secret_file(tmp_path, "github", ""))
    settings = load_settings()
    assert settings.nvd_api_key is not None and settings.nvd_api_key.get_secret_value() == "nvd-key"
    assert settings.github_token is None


@pytest.mark.parametrize("name", ["RADAR_RAPID7_API_KEY", "RADAR_GITHUB_TOKEN", "RADAR_NVD_API_KEY"])
def test_production_refuses_feed_keys_in_plain_variables(tmp_path, monkeypatch: pytest.MonkeyPatch, name: str) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("RADAR_PUBLIC_URL", "https://radar.example.org")
    monkeypatch.setenv("RADAR_APP_SECRET_KEY_FILE", _secret_file(tmp_path, "key", "k" * 40))
    monkeypatch.setenv("RADAR_DB_PASSWORD_FILE", _secret_file(tmp_path, "db", "pw"))
    monkeypatch.setenv(name, "a-key")
    with pytest.raises(SettingsError, match=name):
        load_settings()


def test_empty_variables_from_compose_mean_not_set() -> None:
    settings = make_settings(oidc_issuer="", oidc_client_id=" ")
    assert settings.oidc_issuer is None and settings.oidc_client_id is None and not settings.oidc_enabled


def test_production_refuses_secrets_in_plain_variables(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("RADAR_PUBLIC_URL", "https://radar.example.org")
    monkeypatch.setenv("RADAR_APP_SECRET_KEY", "k" * 40)
    monkeypatch.setenv("RADAR_DB_PASSWORD_FILE", _secret_file(tmp_path, "db", "pw"))
    with pytest.raises(SettingsError, match="RADAR_APP_SECRET_KEY"):
        load_settings()


def test_development_accepts_plain_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RADAR_ENVIRONMENT", "development")
    monkeypatch.setenv("RADAR_PUBLIC_URL", "http://localhost:5173")
    monkeypatch.setenv("RADAR_APP_SECRET_KEY", "k" * 40)
    monkeypatch.setenv("RADAR_DATABASE_URL", "postgresql+psycopg://u:p@localhost/db")
    assert load_settings().public_url == "http://localhost:5173"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("https://Radar.Example.org/", "https://radar.example.org"),
        ("https://radar.example.org:8443", "https://radar.example.org:8443"),
    ],
)
def test_public_url_is_normalised(value: str, expected: str) -> None:
    assert make_settings(public_url=value).public_url == expected


@pytest.mark.parametrize(
    "value",
    ["http://radar.example.org", "https://radar.example.org/app", "https://user:pw@radar.example.org", "radar"],
)
def test_public_url_must_be_an_https_origin_in_production(value: str) -> None:
    with pytest.raises(ValueError):
        make_settings(environment="production", public_url=value)


def test_oidc_settings_come_together() -> None:
    with pytest.raises(ValueError, match="together"):
        make_settings(oidc_issuer="https://idp.example/realms/x")
    settings = make_settings(
        oidc_issuer="https://idp.example/realms/x", oidc_client_id="radar", oidc_client_secret=SecretStr("s")
    )
    assert settings.oidc_enabled
    assert settings.oidc_redirect_uri == "https://radar.test/api/auth/oidc/callback"


def test_group_map_grants_are_validated() -> None:
    make_settings(oidc_group_map={"GG-A": "admin", "GG-B": "site:bga:owner", "GG-C": "team:bga:linux:analyst"})
    for grant in ("superuser", "site:BGA:owner", "team:bga:linux:owner", "team:bga:analyst", "team:bga:Linux:viewer"):
        with pytest.raises(ValueError, match="grants"):
            make_settings(oidc_group_map={"GG-A": grant})


@pytest.mark.parametrize("algorithms", [["HS256"], ["none"], []])
def test_only_asymmetric_id_token_algorithms(algorithms: list[str]) -> None:
    with pytest.raises(ValueError, match="asymmetric"):
        make_settings(oidc_algorithms=algorithms)


def test_short_secret_key_is_refused() -> None:
    with pytest.raises(ValueError, match="32 characters"):
        make_settings(app_secret_key="short")


def test_some_login_method_is_required() -> None:
    with pytest.raises(ValueError, match="nobody can sign in"):
        make_settings(local_login_enabled=False)


def test_app_role_must_be_an_identifier() -> None:
    with pytest.raises(ValueError, match="identifier"):
        make_settings(db_app_role='radar"; DROP ROLE postgres; --')


def test_public_url_defaults_to_the_host_origin() -> None:
    settings = make_settings(public_url="", host_origin="https://dcvmcp01.bgk-it.de:4444")
    assert settings.public_url == "https://dcvmcp01.bgk-it.de:4444"
    assert settings.allowed_origins == {"https://dcvmcp01.bgk-it.de:4444"}


def test_a_netscaler_name_and_the_host_are_both_allowed() -> None:
    settings = make_settings(public_url="https://radar.cdc.bgk-it.de", host_origin="https://dcvmcp01:4444")
    assert settings.public_url == "https://radar.cdc.bgk-it.de"
    assert settings.allowed_origins == {"https://radar.cdc.bgk-it.de", "https://dcvmcp01:4444"}


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("https://dcvmcp01.bgk-it.de:443", "https://dcvmcp01.bgk-it.de"),  # browsers omit the default port
        ("https://DCVMCP01:4444/", "https://dcvmcp01:4444"),
        ("https://[::1]:8443", "https://[::1]:8443"),
    ],
)
def test_origins_match_what_browsers_send(value: str, expected: str) -> None:
    assert make_settings(public_url=value).public_url == expected


def test_public_url_or_host_origin_is_required() -> None:
    with pytest.raises(ValueError):
        make_settings(public_url="", host_origin="")

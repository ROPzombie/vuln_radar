"""Local accounts: creation by an admin, setup links, resets, password changes."""

from __future__ import annotations

from datetime import timedelta
from urllib.parse import urlsplit

import httpx
import pyotp
import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bgk_vuln_radar.auth.sessions import SESSION_COOKIE
from bgk_vuln_radar.core.settings import Settings
from bgk_vuln_radar.models import AccountSetupToken, AppUser, AuditLog
from bgk_vuln_radar.models.base import utcnow

from conftest import LocalAdmin, login, sign_in_as

pytestmark = pytest.mark.db

NEW_PASSWORD = "Sommerwiese am Deich 42"


def token_of(setup_url: str) -> str:
    parts = urlsplit(setup_url)
    assert parts.path == "/setup" and not parts.query, "the token travels in the fragment only"
    return parts.fragment


async def create_account(client: httpx.AsyncClient, csrf: str, **body: object) -> dict[str, object]:
    payload = {"username": "erika", "display_name": "Erika Mustermann", "email": "erika@bgk-it.de", **body}
    response = await client.post("/api/users", json=payload, headers={"X-CSRF-Token": csrf})
    assert response.status_code == 201, response.text
    created: dict[str, object] = response.json()
    return created


async def complete_setup(client: httpx.AsyncClient, token: str, password: str = NEW_PASSWORD) -> str:
    """Run the setup page's two calls; returns the enrolled TOTP secret."""
    info = await client.post("/api/auth/setup/start", json={"token": token})
    assert info.status_code == 200, info.text
    secret = info.json()["totp_secret"]
    done = await client.post(
        "/api/auth/setup/complete", json={"token": token, "password": password, "totp": pyotp.TOTP(secret).now()}
    )
    assert done.status_code == 204, done.text
    return str(secret)


async def test_admin_creates_an_account_and_the_person_sets_it_up(
    client: httpx.AsyncClient,
    make_admin,
    sessionmaker: async_sessionmaker[AsyncSession],  # type: ignore[no-untyped-def]
) -> None:
    admin_info = await login(client, await make_admin())
    created = await create_account(client, str(admin_info["csrf_token"]), is_admin=False)
    assert created["user"]["pending_setup"] is True  # type: ignore[index]
    token = token_of(str(created["setup_url"]))

    client.cookies.clear()  # the new person, in another browser
    info = (await client.post("/api/auth/setup/start", json={"token": token})).json()
    assert info["username"] == "erika" and info["min_password_length"] == 12
    assert info["otpauth_uri"].startswith("otpauth://totp/bgk-vuln-radar:erika?secret=")
    again = (await client.post("/api/auth/setup/start", json={"token": token})).json()
    assert again["totp_secret"] == info["totp_secret"], "a reload shows the same QR code"

    totp = pyotp.TOTP(info["totp_secret"])
    for password, code, message in [
        ("short", totp.now(), "at least 12"),
        ("erika-is-my-password", totp.now(), "must not contain"),
        (NEW_PASSWORD, "000000", "code does not match"),
    ]:
        bad = await client.post("/api/auth/setup/complete", json={"token": token, "password": password, "totp": code})
        assert bad.status_code == 400 and message in bad.json()["detail"]

    done = await client.post(
        "/api/auth/setup/complete", json={"token": token, "password": NEW_PASSWORD, "totp": totp.now()}
    )
    assert done.status_code == 204
    assert (await client.post("/api/auth/setup/start", json={"token": token})).status_code == 404, "used up"

    # The code used for the setup cannot be used again; the next one signs in.
    login_body = {"username": "erika", "password": NEW_PASSWORD, "totp": totp.at(utcnow() + timedelta(seconds=30))}
    signed_in = await client.post("/api/auth/local/login", json=login_body)
    assert signed_in.status_code == 200 and signed_in.json()["user"]["is_admin"] is False

    async with sessionmaker() as db:
        entries = (await db.scalars(select(AuditLog).order_by(AuditLog.id))).all()
    assert [e.action for e in entries if e.action.startswith("user.")] == ["user.create", "user.setup_complete"]
    assert all(token not in str(e.details) for e in entries), "the link never goes into the audit log"


async def test_a_pending_account_cannot_sign_in(client: httpx.AsyncClient, make_admin) -> None:  # type: ignore[no-untyped-def]
    admin_info = await login(client, await make_admin())
    await create_account(client, str(admin_info["csrf_token"]))
    client.cookies.clear()
    attempt = await client.post("/api/auth/local/login", json={"username": "erika", "password": "x", "totp": "123456"})
    assert attempt.status_code == 401


async def test_expired_and_unknown_links(
    client: httpx.AsyncClient,
    make_admin,
    sessionmaker: async_sessionmaker[AsyncSession],  # type: ignore[no-untyped-def]
) -> None:
    admin_info = await login(client, await make_admin())
    token = token_of(str((await create_account(client, str(admin_info["csrf_token"])))["setup_url"]))
    async with sessionmaker() as db:
        await db.execute(update(AccountSetupToken).values(expires_at=utcnow() - timedelta(seconds=1)))
        await db.commit()
    assert (await client.post("/api/auth/setup/start", json={"token": token})).status_code == 404
    unknown = await client.post("/api/auth/setup/start", json={"token": "A" * 43})
    assert unknown.status_code == 404 and "Ask an admin" in unknown.json()["detail"]


async def test_reset_ends_sessions_and_old_credentials(
    client: httpx.AsyncClient,
    make_admin,
    settings: Settings,  # type: ignore[no-untyped-def]
) -> None:
    person: LocalAdmin = await make_admin("erika", "first password 12345", is_admin=False)
    browser = httpx.AsyncClient(transport=client._transport, base_url="https://radar.test")
    await login(browser, person)
    assert (await browser.get("/api/session")).status_code == 200

    admin_info = await login(client, await make_admin())
    reset = await client.post(
        f"/api/users/{person.id}/setup-link", headers={"X-CSRF-Token": str(admin_info["csrf_token"])}
    )
    assert reset.status_code == 200
    assert (await browser.get("/api/session")).status_code == 401, "signed out everywhere"
    old = {"username": "erika", "password": "first password 12345", "totp": person.next_code()}
    assert (await browser.post("/api/auth/local/login", json=old)).status_code == 401

    await complete_setup(browser, token_of(reset.json()["setup_url"]))
    users = {u["username"]: u for u in (await client.get("/api/users")).json()}
    assert users["erika"]["pending_setup"] is False


async def test_only_admins_manage_accounts(
    client: httpx.AsyncClient, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings
) -> None:
    csrf = await sign_in_as(client, sessionmaker, settings, name="analyst")
    headers = {"X-CSRF-Token": csrf}
    assert (
        await client.post("/api/users", json={"username": "x-user", "display_name": "X"}, headers=headers)
    ).status_code == 403


async def test_admins_cannot_lock_themselves_out(client: httpx.AsyncClient, make_admin) -> None:  # type: ignore[no-untyped-def]
    admin_info = await login(client, await make_admin())
    me = admin_info["user"]["id"]  # type: ignore[index]
    headers = {"X-CSRF-Token": str(admin_info["csrf_token"])}
    assert (await client.patch(f"/api/users/{me}", json={"is_admin": False}, headers=headers)).status_code == 400
    assert (await client.patch(f"/api/users/{me}", json={"is_active": False}, headers=headers)).status_code == 400
    assert (await client.post(f"/api/users/{me}/setup-link", headers=headers)).status_code == 400


async def test_admin_rights_of_local_accounts_only(
    client: httpx.AsyncClient,
    make_admin,
    sessionmaker: async_sessionmaker[AsyncSession],  # type: ignore[no-untyped-def]
) -> None:
    admin_info = await login(client, await make_admin())
    headers = {"X-CSRF-Token": str(admin_info["csrf_token"])}
    local = (await create_account(client, str(admin_info["csrf_token"])))["user"]
    granted = await client.patch(f"/api/users/{local['id']}", json={"is_admin": True}, headers=headers)  # type: ignore[index]
    assert granted.status_code == 200 and granted.json()["is_admin"] is True
    async with sessionmaker() as db:
        idp_user = AppUser(auth_source="oidc", issuer="https://idp.test", subject="s-1", display_name="IdP User")
        db.add(idp_user)
        await db.commit()
    refused = await client.patch(f"/api/users/{idp_user.id}", json={"is_admin": True}, headers=headers)
    assert refused.status_code == 400 and "IdP groups" in refused.json()["detail"]
    no_link = await client.post(f"/api/users/{idp_user.id}/setup-link", headers=headers)
    assert no_link.status_code == 400


async def test_duplicate_usernames_are_refused(client: httpx.AsyncClient, make_admin) -> None:  # type: ignore[no-untyped-def]
    admin_info = await login(client, await make_admin())
    await create_account(client, str(admin_info["csrf_token"]))
    again = await client.post(
        "/api/users",
        json={"username": "erika", "display_name": "Other"},
        headers={"X-CSRF-Token": str(admin_info["csrf_token"])},
    )
    assert again.status_code == 409


async def test_password_change(client: httpx.AsyncClient, make_admin) -> None:  # type: ignore[no-untyped-def]
    person: LocalAdmin = await make_admin("erika", "first password 12345", is_admin=False)
    other_browser = httpx.AsyncClient(transport=client._transport, base_url="https://radar.test")
    await login(other_browser, person)
    info = await login(client, person)
    headers = {"X-CSRF-Token": str(info["csrf_token"])}

    wrong = {"current_password": "not it", "new_password": NEW_PASSWORD, "totp": "000000"}
    assert (await client.post("/api/auth/password", json=wrong, headers=headers)).status_code == 400
    right = {"current_password": "first password 12345", "new_password": NEW_PASSWORD, "totp": person.next_code()}
    changed = await client.post("/api/auth/password", json=right, headers=headers)
    assert changed.status_code == 204, changed.text
    assert (await client.get("/api/session")).status_code == 200, "this session stays"
    assert (await other_browser.get("/api/session")).status_code == 401, "other sessions end"
    assert SESSION_COOKIE in client.cookies


def test_cli_create_admin_prints_a_setup_link(
    database_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from bgk_vuln_radar import cli

    monkeypatch.setattr(cli, "configure_logging", lambda *a, **k: None)
    for name, value in {
        "RADAR_ENVIRONMENT": "test",
        "RADAR_HOST_ORIGIN": "https://dcvmcp01.bgk-it.de:4444",
        "RADAR_APP_SECRET_KEY": "test-secret-key-" + "x" * 40,
        "RADAR_DATABASE_URL": database_url,
    }.items():
        monkeypatch.setenv(name, value)
    assert cli.main(["create-admin", "--username", "cli-admin", "--display-name", "CLI Admin"]) == 0
    out = capsys.readouterr().out
    assert "https://dcvmcp01.bgk-it.de:4444/setup#" in out
    assert cli.main(["create-admin", "--username", "cli-admin"]) == 1, "exists already"
    assert cli.main(["reset-sign-in", "--username", "cli-admin"]) == 0
    assert cli.main(["reset-sign-in", "--username", "nobody"]) == 1

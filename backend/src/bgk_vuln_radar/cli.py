"""Command line: ``bgk-vuln-radar <command>``. See ``bgk-vuln-radar --help``.

The containers run ``api``, ``worker`` and ``migrate``. Administrators use
``create-admin``, ``reset-sign-in``, ``ingest`` and ``sources`` through
``docker compose run``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from importlib.resources import files

from bgk_vuln_radar import __version__
from bgk_vuln_radar.core.logging import configure_logging
from bgk_vuln_radar.core.settings import Settings, SettingsError, load_settings
from bgk_vuln_radar.sources.registry import CONNECTORS
from bgk_vuln_radar.worker.app import EGRESS_QUEUES, INTERNAL_QUEUES


def alembic_config(settings: Settings) -> object:
    from alembic.config import Config

    config = Config()
    config.set_main_option("script_location", str(files("bgk_vuln_radar") / "migrations"))
    # Passed as an attribute, not as an ini option: no interpolation of '%' in passwords.
    config.attributes["url"] = settings.sqlalchemy_url
    return config


def _cmd_api(settings: Settings, args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run(
        "bgk_vuln_radar.api.app:create_app",
        factory=True,
        host=args.host,
        port=args.port,
        # Client addresses come from X-Forwarded-For, but only when the TLS
        # proxy sent it; anyone else's header is ignored.
        proxy_headers=True,
        forwarded_allow_ips=settings.forwarded_allow_ips,
        server_header=False,
        log_config=None,
        access_log=False,
        loop="uvloop",
        http="httptools",
        timeout_graceful_shutdown=20,
    )
    return 0


def _cmd_worker(settings: Settings, args: argparse.Namespace) -> int:
    from bgk_vuln_radar.worker.app import run_worker

    queues = [q.strip() for q in args.queues.split(",") if q.strip()]
    asyncio.run(run_worker(settings, queues, concurrency=args.concurrency))
    return 0


def _cmd_migrate(settings: Settings, args: argparse.Namespace) -> int:
    from alembic import command

    from bgk_vuln_radar.core.db import create_engine
    from bgk_vuln_radar.core.dbroles import apply_grants

    command.upgrade(alembic_config(settings), "head")  # type: ignore[arg-type]

    async def grants() -> bool:
        engine = create_engine(settings, application_name="bgk-vuln-radar-migrate")
        try:
            async with engine.begin() as conn:
                return await apply_grants(conn, settings.db_app_role)
        finally:
            await engine.dispose()

    if asyncio.run(grants()):
        print(f"schema up to date; privileges granted to {settings.db_app_role}")
    else:
        print(f"schema up to date; role {settings.db_app_role} does not exist, no privileges granted")
    return 0


def _print_setup_link(username: str, url: str, expires: str) -> None:
    print(
        f"\nSetup link for {username!r}, valid until {expires} (UTC). It is shown only once.\n"
        f"  {url}\n"
        "Give it to the person over a trusted channel. Opening it, they set a password and add\n"
        "the account to an authenticator app (TOTP); then they sign in."
    )


def _run_account_task(settings: Settings, action: str, args: argparse.Namespace) -> int:
    from sqlalchemy import select

    from bgk_vuln_radar.auth.accounts import AccountError, create_local_user, issue_setup_link
    from bgk_vuln_radar.core import audit
    from bgk_vuln_radar.core.db import create_engine, create_sessionmaker
    from bgk_vuln_radar.models import AppUser

    async def run() -> tuple[str, str]:
        engine = create_engine(settings, application_name="bgk-vuln-radar-cli")
        try:
            async with create_sessionmaker(engine)() as db:
                if action == "create":
                    user = await create_local_user(
                        db,
                        username=args.username,
                        display_name=args.display_name or args.username,
                        email=args.email,
                        is_admin=True,
                    )
                else:
                    found = await db.scalar(select(AppUser).where(AppUser.username == args.username))
                    if found is None:
                        raise AccountError(f"No local account named {args.username!r}.")
                    user = found
                url, expires_at = await issue_setup_link(db, settings, user, created_by=None)
                audit.record(
                    db,
                    "user.create" if action == "create" else "user.reset_sign_in",
                    actor=None,
                    target_type="user",
                    target_id=user.id,
                    details={"username": user.username, "is_admin": user.is_admin, "via": "cli"},
                )
                await db.commit()
                return url, expires_at.strftime("%Y-%m-%d %H:%M")
        finally:
            await engine.dispose()

    try:
        url, expires = asyncio.run(run())
    except AccountError as exc:
        print(exc, file=sys.stderr)
        return 1
    _print_setup_link(args.username, url, expires)
    return 0


def _cmd_create_admin(settings: Settings, args: argparse.Namespace) -> int:
    """First admin of a new installation, or another one when nobody can sign in."""
    return _run_account_task(settings, "create", args)


def _cmd_reset_sign_in(settings: Settings, args: argparse.Namespace) -> int:
    """Recovery: password and TOTP of a local account are removed; a new setup link replaces them."""
    return _run_account_task(settings, "reset", args)


def _cmd_ingest(settings: Settings, args: argparse.Namespace) -> int:
    from bgk_vuln_radar.sources.runner import run_connector
    from bgk_vuln_radar.worker.app import WorkerResources

    names = list(CONNECTORS) if args.source == "all" else [args.source]

    async def ingest() -> int:
        resources = WorkerResources.create(settings)
        failed = 0
        try:
            for name in names:
                try:
                    summary = await run_connector(
                        CONNECTORS[name](), resources.sessionmaker, resources.feed_http, settings
                    )
                    print(json.dumps(summary.as_dict()))
                except Exception as exc:
                    failed += 1
                    print(json.dumps({"source": name, "status": "failed", "error": repr(exc)}))
        finally:
            await resources.aclose()
        return 1 if failed else 0

    return asyncio.run(ingest())


def _cmd_sources(settings: Settings, args: argparse.Namespace) -> int:
    from bgk_vuln_radar.core.db import create_engine, create_sessionmaker
    from bgk_vuln_radar.models.base import utcnow
    from bgk_vuln_radar.sources.health import all_health

    async def show() -> None:
        engine = create_engine(settings, application_name="bgk-vuln-radar-cli")
        try:
            async with create_sessionmaker(engine)() as db:
                for h in await all_health(db, list(CONNECTORS.values()), utcnow()):
                    success = h.last_success_at.isoformat(timespec="minutes") if h.last_success_at else "-"
                    flag = " ANOMALY" if h.anomaly else ""
                    print(f"{h.name:<16} {h.status:<10} last success {success:<22} records {h.records_last_run}{flag}")
                    if h.last_error:
                        print(f"{'':<16} last error: {h.last_error}")
        finally:
            await engine.dispose()

    asyncio.run(show())
    return 0


def _schema_settings() -> Settings:
    """Settings good enough to build the app for schema export, without a deployment."""
    try:
        return load_settings()
    except SettingsError:
        return Settings(
            environment="development",
            public_url="http://localhost:5173",
            app_secret_key="schema-export-only-" + "x" * 32,
            database_url="postgresql+psycopg://schema:export@localhost/none",
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bgk-vuln-radar", description="SBOM-driven 24h vulnerability radar")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    api = sub.add_parser("api", help="serve the HTTP API")
    api.add_argument("--host", default="0.0.0.0")  # noqa: S104 - inside the container, behind the TLS proxy
    api.add_argument("--port", type=int, default=8000)
    worker = sub.add_parser("worker", help="work job queues until stopped")
    worker.add_argument(
        "--queues",
        default=",".join(INTERNAL_QUEUES),
        help=f"comma-separated; egress worker: {','.join(EGRESS_QUEUES)}, internal worker: {','.join(INTERNAL_QUEUES)}",
    )
    worker.add_argument("--concurrency", type=int, default=2)
    sub.add_parser("migrate", help="apply database migrations, then grant the app role its privileges")
    admin = sub.add_parser("create-admin", help="create a local admin account; prints its setup link")
    admin.add_argument("--username", required=True)
    admin.add_argument("--display-name", default="")
    admin.add_argument("--email", default=None)
    reset = sub.add_parser("reset-sign-in", help="reset password and TOTP of a local account; prints a setup link")
    reset.add_argument("--username", required=True)
    ingest = sub.add_parser("ingest", help="run feed connectors once, now")
    ingest.add_argument("source", choices=[*CONNECTORS, "all"])
    sub.add_parser("sources", help="show the health of every feed")
    sub.add_parser("openapi", help="print the OpenAPI schema (for the frontend's typed client)")

    args = parser.parse_args(argv)
    if args.command == "openapi":
        from bgk_vuln_radar.api.app import create_app

        print(json.dumps(create_app(_schema_settings()).openapi(), indent=2))
        return 0

    try:
        settings = load_settings()
    except SettingsError as exc:
        print(exc, file=sys.stderr)
        return 2
    configure_logging(settings.log_level, json=settings.log_json)
    commands = {
        "api": _cmd_api,
        "worker": _cmd_worker,
        "migrate": _cmd_migrate,
        "create-admin": _cmd_create_admin,
        "reset-sign-in": _cmd_reset_sign_in,
        "ingest": _cmd_ingest,
        "sources": _cmd_sources,
    }
    return commands[args.command](settings, args)


if __name__ == "__main__":
    sys.exit(main())

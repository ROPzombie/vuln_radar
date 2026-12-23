"""Command line: ``bgk-vuln-radar <command>``. See ``bgk-vuln-radar --help``.

The containers run ``api``, ``worker`` and ``migrate``. Administrators use
``create-admin``, ``reset-sign-in``, ``ingest``, ``normalize``, ``sources``
and ``mail`` through ``docker compose run`` or ``exec`` (``mail`` in
worker-egress, which may reach the relay).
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
from bgk_vuln_radar.normalize.runner import NORMALIZERS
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

    granted = asyncio.run(grants())
    if not _report_schema(settings):
        return 1
    if granted:
        print(f"schema up to date; privileges granted to {settings.db_app_role}")
    else:
        print(f"schema up to date; role {settings.db_app_role} does not exist, no privileges granted")
    return 0


def _report_schema(settings: Settings) -> bool:
    """Compare the database with the models; False if a table or column is missing."""
    from bgk_vuln_radar.core.schema import check

    missing, other = check(settings.sqlalchemy_url)
    for line in other:
        print(f"schema differs from the code (reported, not fatal): {line}", file=sys.stderr)
    for line in missing:
        print(f"schema lacks what the code needs: {line}", file=sys.stderr)
    return not missing


def _cmd_check_schema(settings: Settings, args: argparse.Namespace) -> int:
    if not _report_schema(settings):
        return 1
    print("schema matches the code")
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
    from bgk_vuln_radar.worker.app import WorkerResources, build_app, defer_normalize

    names = list(CONNECTORS) if args.source == "all" else [args.source]

    async def ingest() -> int:
        resources = WorkerResources.create(settings)
        failed = 0
        try:
            # Normalisation is queued for the worker without internet access,
            # as after a scheduled run; it never runs where this command does.
            async with build_app(settings).open_async() as app:
                for name in names:
                    try:
                        summary = await run_connector(
                            CONNECTORS[name](), resources.sessionmaker, resources.feed_http, settings
                        )
                        if summary.status == "success" and summary.records_changed and name in NORMALIZERS:
                            await defer_normalize(app, name)
                        print(json.dumps(summary.as_dict()))
                    except Exception as exc:
                        failed += 1
                        print(json.dumps({"source": name, "status": "failed", "error": repr(exc)}))
        finally:
            await resources.aclose()
        return 1 if failed else 0

    return asyncio.run(ingest())


def _cmd_normalize(settings: Settings, args: argparse.Namespace) -> int:
    from bgk_vuln_radar.worker.app import build_app, defer_normalize

    names = list(NORMALIZERS) if args.source == "all" else [args.source]

    async def queue() -> None:
        # The worker runs it, under the same lock as every normalisation of the feed.
        async with build_app(settings).open_async() as app:
            for name in names:
                queued = await defer_normalize(app, name, everything=True)
                print(json.dumps({"source": name, "queued": queued}))

    asyncio.run(queue())
    print("Follow it with: docker compose logs -f worker | grep normalize.finished", file=sys.stderr)
    return 0


def _cmd_match(settings: Settings, args: argparse.Namespace) -> int:
    from sqlalchemy import select

    from bgk_vuln_radar.core.db import create_engine, create_sessionmaker
    from bgk_vuln_radar.models import Site
    from bgk_vuln_radar.worker.app import build_app, defer_match

    async def queue() -> int:
        site_id = None
        if args.site != "all":
            engine = create_engine(settings)
            async with create_sessionmaker(engine)() as db:
                site_id = await db.scalar(select(Site.id).where(Site.slug == args.site))
            await engine.dispose()
            if site_id is None:
                print(f"no site {args.site!r}", file=sys.stderr)
                return 1
        async with build_app(settings).open_async() as app:
            queued = await defer_match(app, site_id)
        print(json.dumps({"site": args.site, "queued": queued}))
        return 0

    result = asyncio.run(queue())
    print("Follow it with: docker compose logs -f worker | grep match.finished", file=sys.stderr)
    return result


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


async def health_checks(settings: Settings) -> list[tuple[int, str, str]]:
    """What a monitoring system asks, as (state, check, text); 0: ok, 1: warning, 2: critical.

    The feeds warn, since most of their failures pass by themselves; a site whose matching is overdue is
    critical: its findings are out of date, and nothing in the interface says so.
    """
    from datetime import UTC

    from bgk_vuln_radar.core.db import create_engine, create_sessionmaker
    from bgk_vuln_radar.matching.health import overdue
    from bgk_vuln_radar.models.base import utcnow
    from bgk_vuln_radar.sources.health import all_health

    engine = create_engine(settings, application_name="bgk-vuln-radar-cli")
    try:
        async with create_sessionmaker(engine)() as db:
            now = utcnow()
            feeds = await all_health(db, list(CONNECTORS.values()), now)
            late = await overdue(db, now)
    finally:
        await engine.dispose()
    unhealthy = [
        f"{feed.name} ({feed.status if feed.status != 'ok' else 'far fewer records than usual'})"
        for feed in feeds
        if feed.status in ("stale", "failing") or feed.anomaly
    ]
    sites = [
        f"{site.slug} ({f'last {site.matched_at.astimezone(UTC):%Y-%m-%d %H:%M} UTC' if site.matched_at else 'never'})"
        for site in late
    ]
    return [
        (1, "feeds", f"{len(unhealthy)} of {len(feeds)} unhealthy: {', '.join(unhealthy)}")
        if unhealthy
        else (0, "feeds", f"{len(feeds)} feeds, none unhealthy"),
        (2, "matching", f"overdue: {', '.join(sites)}") if sites else (0, "matching", "no site is overdue"),
    ]


def _cmd_health(settings: Settings, args: argparse.Namespace) -> int:
    """One line per check, ``<state> <check> <text>``; the worst state is the exit code
    (``scripts/checkmk-radar.sh`` turns the lines into Checkmk services)."""
    checks = asyncio.run(health_checks(settings))
    for state, check, line in checks:
        print(state, check, line)
    return max(state for state, _, _ in checks)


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


def _cmd_teams(settings: Settings, args: argparse.Namespace) -> int:
    from bgk_vuln_radar.core.db import create_engine, create_sessionmaker
    from bgk_vuln_radar.models.base import utcnow
    from bgk_vuln_radar.notify.teams import send_test
    from bgk_vuln_radar.sources.http import create_feed_http_client

    async def run() -> int:
        engine = create_engine(settings)
        sessionmaker = create_sessionmaker(engine)
        http = create_feed_http_client(settings.http_user_agent)
        try:
            status, error = await send_test(sessionmaker, settings, http, utcnow())
            print(f"{status}: {error}" if error else status)
            return 0 if status == "sent" else 1
        finally:
            await http.aclose()
            await engine.dispose()

    del args
    return asyncio.run(run())


def _cmd_mail(settings: Settings, args: argparse.Namespace) -> int:
    from sqlalchemy import select

    from bgk_vuln_radar.core.db import create_engine, create_sessionmaker
    from bgk_vuln_radar.models import Site, Team
    from bgk_vuln_radar.models.base import utcnow
    from bgk_vuln_radar.notify.recipients import Scope
    from bgk_vuln_radar.notify.send import digest_preview, send_test

    async def run() -> int:
        engine = create_engine(settings)
        sessionmaker = create_sessionmaker(engine)
        try:
            if args.mail_command == "test":
                status, error = await send_test(sessionmaker, settings, args.to, utcnow())
                print(f"{status}: {error}" if error else status)
                return 0 if status == "sent" else 1
            if args.mail_command == "news":
                from bgk_vuln_radar.notify import news
                from bgk_vuln_radar.notify.recipients import Recipient

                viewer = news.Member(admin=True) if args.admin else news.Everyone()
                reader = news.Reader(Recipient("preview@radar.invalid", args.language), viewer, True, args.admin)
                async with sessionmaker() as db:
                    count, mail = await news.preview(db, reader, settings, utcnow(), args.hours)
                if mail is None:
                    print(
                        f"(no announcement in the last {args.hours} hours that this mail would hold)", file=sys.stderr
                    )
                    return 0
                print(f"Subject: {mail.subject}\n\n{mail.text}")
                start, end = news.mail_hours(settings)
                print(
                    f"({count} announcements; the mail goes out on weekdays from {start}:00 to {end}:00)",
                    file=sys.stderr,
                )
                return 0
            async with sessionmaker() as db:
                site = await db.scalar(select(Site).where(Site.slug == args.site))
                if site is None:
                    print(f"no site {args.site!r}", file=sys.stderr)
                    return 1
                team = None
                if args.team:
                    team = await db.scalar(select(Team).where(Team.site_id == site.id, Team.slug == args.team))
                    if team is None:
                        print(f"no team {args.team!r} in {args.site}", file=sys.stderr)
                        return 1
                scope = Scope(site.id, site.slug, site.name, team.id if team else None, team.name if team else None)
                report, rendered = await digest_preview(db, scope, settings, utcnow(), args.language)
            print(f"Subject: {rendered.subject}\n\n{rendered.text}")
            if not report.news:
                print("(nothing new: the digest would not go out)", file=sys.stderr)
            return 0
        finally:
            await engine.dispose()

    return asyncio.run(run())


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
    sub.add_parser("check-schema", help="compare the database's tables and columns with the code's")
    admin = sub.add_parser("create-admin", help="create a local admin account; prints its setup link")
    admin.add_argument("--username", required=True)
    admin.add_argument("--display-name", default="")
    admin.add_argument("--email", default=None)
    reset = sub.add_parser("reset-sign-in", help="reset password and TOTP of a local account; prints a setup link")
    reset.add_argument("--username", required=True)
    ingest = sub.add_parser("ingest", help="run feed connectors once, now")
    ingest.add_argument("source", choices=[*CONNECTORS, "all"])
    normalize = sub.add_parser(
        "normalize", help="queue the normalisation of all stored records of a feed (after an improvement) on the worker"
    )
    normalize.add_argument("source", choices=[*NORMALIZERS, "all"])
    match = sub.add_parser("match", help="queue the matching of a site's software (or of all sites) on the worker")
    match.add_argument("site", help="the site's slug, or all")
    sub.add_parser("sources", help="show the health of every feed")
    sub.add_parser("health", help="feeds and matchings for a monitoring system; exit code 0 ok, 1 warning, 2 critical")
    mail = sub.add_parser("mail", help="test the SMTP relay, or show a digest as it would go out now")
    mail_sub = mail.add_subparsers(dest="mail_command", required=True)
    test = mail_sub.add_parser("test", help="send a test mail through the relay (run it in worker-egress)")
    test.add_argument("to", help="the address to send it to")
    digest = mail_sub.add_parser("digest", help="print the digest of a site or team as it would go out now")
    digest.add_argument("site", help="the site's slug")
    digest.add_argument("--team", default=None, help="a team's slug: its digest instead of the whole site's")
    digest.add_argument("--language", choices=["en", "de"], default="en", help="English or German")
    news = mail_sub.add_parser(
        "news",
        help="print the mail about the News page's announcements of the last hours, as a shared mailbox gets it",
    )
    news.add_argument("--hours", type=int, default=24, help="how far back (default 24)")
    news.add_argument("--language", choices=["en", "de"], default="en", help="English or German")
    news.add_argument("--admin", action="store_true", help="as an admin gets it: with the sites' open findings")
    teams = sub.add_parser("teams", help="test the Teams webhook")
    teams_sub = teams.add_subparsers(dest="teams_command", required=True)
    teams_sub.add_parser("test", help="post a test card to the Teams channel (run it in worker-egress)")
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
        "check-schema": _cmd_check_schema,
        "create-admin": _cmd_create_admin,
        "reset-sign-in": _cmd_reset_sign_in,
        "ingest": _cmd_ingest,
        "normalize": _cmd_normalize,
        "match": _cmd_match,
        "sources": _cmd_sources,
        "health": _cmd_health,
        "mail": _cmd_mail,
        "teams": _cmd_teams,
    }
    return commands[args.command](settings, args)


if __name__ == "__main__":
    sys.exit(main())

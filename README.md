# bgk-vuln-radar

An early-warning radar for BGK IT: it checks the software inventory (SBOMs such as the
Rapid7 InsightVM software export, plus software added by hand) against every
vulnerability published or changed in the last 24 hours, from all relevant sources, and
shows the matches by priority in a browser UI. It complements Rapid7: it reports "a new
CVE affects software we run" before scanner checks exist.

The full design is in [docs/PLAN.md](docs/PLAN.md); installation and upgrades in
[DEPLOYMENT.md](DEPLOYMENT.md). Hosts without git get release archives:
`scripts/make-release.sh` builds one, `scripts/install-update.sh` installs it over the
running version with a backup first.

## Status

**Phase 0 (foundation) is done:**

- Local accounts: admins create them, people set password and authenticator (TOTP)
  through a one-time setup link; reset, password change, replay protection, lockout.
- Optional single sign-on with any OIDC provider (authorization code + PKCE,
  server-side), for when one is available; local accounts then stay for break-glass.
- Sites (central hosting, BGA, ...) as hard boundaries: members see their own sites only;
  admins see and manage every site. Site roles (viewer, analyst, owner) come from IdP groups
  or are granted by hand.
- Teams inside a site (Linux, Windows clients, network, ...), managed by the site's owners:
  members (viewer, analyst, also from IdP groups) see their own teams only. Which software
  a team owns comes with the software inventory in phase 1.
- Append-only audit log, also written to the structured log for Splunk.
- Feed ingestion framework: connector contract, leases, idempotent raw-record storage,
  cursors, conditional requests, retries, health tracking. First connector: CISA KEV.
- Job queue on PostgreSQL (Procrastinate) with split workers.
- UI shell: radar, sources, sites with members and teams, users, audit log. Pages of
  phase 1 are placeholders.
- Hardened Docker Compose stack (built and tested end to end), host name and network
  settings in `.env`, inbound and outbound firewall rules, GitLab CI, encrypted backups.

**Phase 1, first part (done):** each site's software stack from the Rapid7 Bulk Export
(through pyR7ivm, daily at 05:00): a new site starts empty, admins select its Rapid7 asset
groups (with a preview), teams own the software of the machines in their own asset
groups, exposure comes from asset groups, and the machines are aggregated away (no host
name, IP or machine ID is stored). The Software page shows each site's, or each team's,
software.

**Next, phase 1:** CVE List V5, NVD, EPSS, OSV, Oracle Linux OVAL, EUVD and Exploit-Index
connectors; identity resolution and the review queue; version-aware matching, P1–P4
priorities, the radar view and daily digests; CSV imports and software added by hand for
what Rapid7 does not see (appliances).

## Architecture

```
Browser ─HTTPS─▶ NetScaler ─▶ proxy (nginx: TLS, CSP, static UI, /api → api)
                                 │
                                api (FastAPI) ──────────────────────▶ IdP (OIDC)
                                 │ queues jobs, reads data
             ┌───────────────────┴──────────────────┐
         worker (no internet)                  worker-egress
         maintenance; phase 1: import, match       feed downloads, notifications
             └──────── db (PostgreSQL 18: data and job queue) ────┘
```

| Part | Technology |
|---|---|
| Backend | Python 3.14, FastAPI, Pydantic 2, SQLAlchemy 2.1 (async, psycopg 3), Alembic |
| Jobs | Procrastinate 3 on PostgreSQL (no Redis) |
| Auth | OIDC client on httpx + joserfc; argon2id, TOTP (pyotp); server-side sessions |
| UI | React 19, TypeScript 5.9 (strict), Vite 8, Mantine 9, TanStack Router and Query, typed client from the OpenAPI schema |
| Runtime | Docker Compose; nginx-unprivileged; structlog JSON logs |

## Security design

- **Same origin, no tokens in the browser.** The UI and `/api` share one origin. The
  session is a `__Host-` cookie (HttpOnly, Secure, SameSite=Strict); the server stores
  only its SHA-256. Idle timeout 30 minutes, absolute 10 hours.
- **CSRF**: a per-session token in a header on every state-changing request, plus
  `Origin`/`Sec-Fetch-Site` checks in front of every route.
- **Local accounts without shared secrets.** Nobody but the owner ever knows a password
  or TOTP seed: admins hand out a one-time setup link (72 hours, only its hash stored, the
  token in the URL fragment so it never reaches a log). Passwords are argon2id hashes,
  TOTP seeds encrypted; a TOTP code works once; five failures lock the account.
- **Strict CSP** without `unsafe-inline` or `eval`: `default-src 'none'`, scripts and
  styles from this origin only. The UI is built for it (no runtime `<style>` tags; verified
  in headless Chromium). Trusted Types run in report-only mode.
- **Untrusted text stays text.** Lint rules ban `dangerouslySetInnerHTML`, HTML
  assignments, `eval` and browser storage.
- **Least privilege everywhere.** The app's database role can read and write rows, not
  change the schema, and only append to the audit log (a trigger refuses UPDATE, DELETE
  and TRUNCATE even for the owner). Containers run read-only, without capabilities, as
  non-root. Only `worker-egress` and the IdP call of `api` reach the internet (HTTPS and
  DNS only, internal networks closed by the host firewall); the worker that parses
  uploads has no route out.
- **Feeds are untrusted input.** HTTPS only, host allowlist per connector (redirects
  included), size caps after decompression, credentials only for their own host, damaged
  records quarantined, never executed.
- **Secrets** only from files (Docker secrets); the app refuses to start if a password is
  in the environment.
- **Supply chain**: images pinned by digest; `uv.lock` with hashes and `exclude-newer`;
  pnpm with frozen lockfile, `minimumReleaseAge` (7 days) and no install scripts; CI runs
  osv-scanner, gitleaks and Trivy.

## Egress allowlist

Hosts the radar fetches from. Each connector is limited to its own hosts in the
application; a perimeter firewall that filters by destination needs the same list for
dcvmcp01. There is no corporate proxy. Phase 0 needs only `www.cisa.gov`.

| Purpose | Hosts |
|---|---|
| CVE List V5 | `api.github.com`, `github.com`, `raw.githubusercontent.com`, `release-assets.githubusercontent.com` |
| NVD | `services.nvd.nist.gov`, `nvd.nist.gov` |
| CISA KEV, EPSS | `www.cisa.gov`, `epss.empiricalsecurity.com` |
| OSV (Ubuntu, AlmaLinux, Debian, SUSE, open-source ecosystems) | `osv-vulnerabilities.storage.googleapis.com`, `api.osv.dev` |
| Oracle Linux (OVAL, not in OSV) | `linux.oracle.com` |
| Rapid7 bulk export (EU region) | `eu.api.insight.rapid7.com`, `s3.eu-central-1.amazonaws.com` (the presigned export files) |
| EUVD, BSI | `euvdservices.enisa.europa.eu`, `wid.cert-bund.de` |
| Exploit intel, MSRC | `securewithumer.github.io`, `gitlab.com`, `api.msrc.microsoft.com` |
| Sign-in, alerts | the IdP; the Teams webhook host |

## Repository layout

```
backend/            Python package bgk_vuln_radar (api, auth, core, models, sources, inventory,
                    worker, migrations), tests, Dockerfile, openapi.json (generated),
                    vendor/ (pyR7ivm wheel, not on PyPI; vendor/README.md)
frontend/           React UI, Dockerfile (static build served by nginx)
nginx/templates/    TLS proxy configuration and security headers
db/init/            creates the application role on first start
docker-compose.yml  the stack;  .env.example: its settings (prefilled for dcvmcp01)
systemd/, scripts/  backup, firewall rules, release archive and update, local dev database
docs/PLAN.md        the approved plan
```

## Development

Requirements: Python 3.14 with [uv](https://docs.astral.sh/uv/), Node 24 with pnpm 12
(`corepack enable`), and PostgreSQL 18 binaries (or a database from the compose file).

Keep virtual environments and `node_modules` out of the Nextcloud-synced folder: set
`UV_PROJECT_ENVIRONMENT` to a local path, and work on the UI in a local clone (or add
`node_modules` and `.venv` to the Nextcloud client's ignore list).

```sh
export RADAR_DEVDB_DIR=~/.local/share/radar-devdb     # outside synced folders
sh scripts/dev-db.sh start
export TEST_DATABASE_URL="$(sh scripts/dev-db.sh url)"  # tests create their own databases
make check                                           # lint, types, tests, build

# Run it: api on :8000, UI dev server on :5173 (proxies /api).
sh scripts/dev-db.sh createdb radar_dev                 # once
export RADAR_ENVIRONMENT=development RADAR_HOST_ORIGIN=http://localhost:5173 \
       RADAR_APP_SECRET_KEY=dev-only-0123456789abcdef0123456789abcdef \
       RADAR_DATABASE_URL="$(sh scripts/dev-db.sh url radar_dev)" RADAR_LOG_JSON=false
make api      # migrates, then serves (keeps running)
# in a second terminal, with the same exports:
(cd backend && uv run bgk-vuln-radar create-admin --username dev)    # once; open the printed link
make ui       # http://localhost:5173
```

After changing the API: `make openapi` regenerates `backend/openapi.json` and the UI's
types (CI fails if they are out of date).

**Adding a feed** means one class in `backend/src/bgk_vuln_radar/sources/` that implements
`Connector.fetch` (see `kev.py`) and an entry in `registry.py`. Storage, scheduling,
retries, cursors and health come with the framework. Test it against recorded fixtures,
not the live feed (`--live` runs the opt-in live tests).

Toolchain notes:

- TypeScript stays on 5.9 until typescript-eslint and openapi-typescript support
  TypeScript 7 (the native compiler has no JavaScript API yet).
- `exclude-newer` in `backend/pyproject.toml` and `minimumReleaseAge` in
  `frontend/pnpm-workspace.yaml` hold back releases younger than a week; move the date
  forward when updating dependencies.

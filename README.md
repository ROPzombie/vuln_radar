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
  settings in `.env`, inbound and outbound firewall rules, GitLab CI definition (no runner yet: `make check`
  before each release), encrypted backups.

**Phase 1, first part (done):** each site's software stack from the Rapid7 Bulk Export
(through pyR7ivm, daily at 05:00): a new site starts empty, admins select its Rapid7 asset
groups (with a preview), teams own the software of the machines in their own asset
groups, exposure comes from asset groups, and the machines are aggregated away (no host
name, IP or machine ID is stored). The Software page shows each site's, or each team's,
software.

**Phase 1, second part (done):** the vulnerability data. CVE List V5 hourly (all of about
414,000 records on the first run, then the deltas), CISA KEV and FIRST EPSS, normalised on the
worker without internet access into vulnerabilities (CVSS per provider, the one shown chosen
CNA first, then CISA's ADP), SSVC, CWE, references and the affected products with their version
ranges as intervals; whatever a record states that is not a version stays marked as not
understood. The **Lookup** page shows all of it for any CVE. PostgreSQL is tuned for its
container.

**Phase 1, step 2 (done):** the Linux distributions' own advisories and the matching. Ubuntu,
Oracle Linux and AlmaLinux from their OVAL files, for the releases on the sites' machines;
the matcher compares each distro package only with its distribution's advisories (dpkg and
RPM version rules, Ubuntu kernels by their ABI, Oracle's UEK streams), Windows itself by its
build line (CVEs of the last 60 days), and other software by vendor and product with the CVE
records' ranges. Findings per site with verdict, confidence, P1–P4 (KEV, EPSS, CVSS, SSVC,
exposure) and the statements that decided them; they follow every change of software or
vulnerability data and resolve themselves with the reason. The
**Findings** page lists them per site and team, **Lookup** shows which of your software a
CVE affects.

**Phase 1, step 4 (done):** Rapid7 coverage. InsightVM's vulnerability content
(which CVEs InsightVM can detect, since when, and the public exploits Rapid7 knows) as a feed,
and Rapid7's detections from the daily export, counted per site, team and CVE (no machine is
stored, the proof is never read). Each finding shows whether InsightVM found it (on how many
machines of the team or site), can detect it, or has no check yet; a detection on the owning
team's machines confirms a finding, and a Metasploit module or Exploit-DB entry makes it P2.
Since 2026-10-26 also Metasploit's own module list (hourly from GitHub: type, rank, check
method) and Rapid7's Emergent Threat Response posts (hourly from the blog's RSS feed): an
exploit or auxiliary module or an ETR post makes a finding P2.

**Phase 1, step 5 (done):** identity resolution. Applications are identified by name: Rapid7's
names and the CVE records' are brought into one form ("Adobe Acrobat Reader - Deutsch" is
Adobe's "Acrobat Reader"), with a small alias list (Python, Microsoft 365 Apps, Chromium's Edge) and each site's
own mapping rules. The **Mapping review** page lists the names no product matches, to map
with a product search or to ignore, and the CVEs InsightVM finds that the radar has no
finding for.

**Phase 1, step 6 (done):** NVD as a feed: NVD's own CVSS scores where a CVE record has none,
and its CPE configurations (affected products and versions) beside the CVE records'; the first
run walks NVD's whole list (about two and a half hours, resumable), later ones read the
changes every two hours. NVD statements count only where they bound the versions. With it,
the CVE list's normaliser reads Google's Chrome records right (they name the fix twice): the
radar had missed Chrome's CVEs.

**Phase 1, step 7 (done):** e-mail, opt-in: each user switches the weekday digest (07:00, the
news since the last one: P1 and P2 listed by software entry with the version to update to, P3
and P4 counted) and mails about new P1 findings on for their sites and teams, in English or
German; site owners can add shared mailboxes. Sent through the SMTP relay from worker-egress;
nothing goes out until the relay is configured.

**Phase 1, step 8 (done):** triage: analysts give findings a status (acknowledged, in progress,
mitigated, not affected), one by one, several at once or all open ones of a software entry; the
site's owners accept a risk for six months at most, and news that raises it to P1 or P2 ends the
acceptance. Settled findings leave the open list and the mails; every change is audited.

**Phase 1, step 9 (done):** the radar, the start page: the news of the last 24, 48 or 72 hours or
7 days by software entry, as in the digest, with tiles by priority, KEV and "no Rapid7 check
yet"; a CVE opens its panel for triage.

**Phase 1, step 10 (done):** ENISA's EUVD (EUVD IDs; exploited there counts like KEV, P1) and
ProjectDiscovery's Nuclei templates (a public exploit, P2). Exploit-Index is not used: its
"Verified" GitHub links are mostly data mirrors.

**Phase 1, step 10a (done 2026-10-29):** Exploit-DB's own list of exploits (a public exploit, P2;
one that only crashes the service is listed but raises nothing; unverified entries are marked).

**Phase 1, step 10b (done 2026-10-29):** Microsoft Teams: a card per site with new P1 findings, and a
digest card every weekday morning, in one channel (its workflow's webhook is a Docker secret).

**Phase 1, step 10c (done 2026-10-29):** Microsoft's exploit status from the Security Update Guide: a
CVE Microsoft has seen exploited is P1, "exploited (Microsoft)".

**Phase 1, step 10d (done 2026-10-29):** Lookup of a BSI WID advisory by its ID: BSI's text, its CVEs
with the caller's open findings of each, a link to BSI's portal; a finding's panel links BSI's advisories.

**Phase 1, step 10e (done 2026-10-29):** Quick-add: *Add to site* on a lookup result's affected products
and *Add to another site* in a finding's panel open the add-software form with the names filled in,
for the caller's sites. The form's product field suggests the names the vulnerability data uses
(most CVEs first); a chosen name fills the vendor too, so the entry is found by its CVEs.

**Phase 1, step 11 (done):** more news: "fix available" (a record names a fix now; in the mails
and on the radar) and "detected by Rapid7" (on the radar only); the radar counts the news by team
and has tiles for public exploits, fixes and detections.

**Phase 1, step 12 (done):** software Rapid7 does not see (appliances): added by hand, one entry
or pasted lines, and lists from CSV files (read in the browser, the server gets the rows); their
findings are listed at once, without news.

**Phase 1, step 13 (done):** noise filters: per site, the kinds of software Rapid7 reports that
matching leaves out (Microsoft Store apps and browser add-ons by default); the entries stay on
the Software page, marked.

**Phase 1, step 14 (done):** the radar tile for internet-facing or DMZ software, a CSV export
of findings (for Excel in German), and BSI CERT-Bund's WID advisories: German advisories whose
version ranges name fixes the CVE records lack (appliances above all).

**Phase 1, step 15 (done):** Microsoft's Security Update Guide: Edge's own fixed builds for
Chromium's CVEs (which the CVE list names for Chrome only), and the KB article of each Windows fix.

**Next, phase 1:** the Teams channel; Exploit-DB's own list once gitlab.com is reachable.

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

Each connector may contact only its own hosts, redirects included; a perimeter firewall that
filters by destination needs the same hosts for dcvmcp01. There is no corporate proxy. The
list, with ports and since when each host is needed, is in
[DEPLOYMENT.md, "Firewall requirements"](DEPLOYMENT.md#firewall-requirements).

## Repository layout

```
backend/            Python package bgk_vuln_radar (api, auth, core, models, sources, normalize, inventory,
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
make audit                                           # known vulnerabilities in the locked dependencies
make smoke                                           # the images and the stack once, as on the host (Docker)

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

Before handing a release over, `make smoke` (`scripts/smoke-stack.sh`) builds the archive,
unpacks it into a temporary directory with a throwaway `.env`, random secrets and a
self-signed certificate, builds the images and starts the stack as `install-update.sh`
does, checks the proxy, the CLI and the schema, and removes everything again. It finds
what the tests cannot: a build that fails inside the image, a migration that fails on an
empty database, a container that dies after starting, a file missing from the archive.
It needs Docker (project `radar-smoke`, image tag `smoke`) and refuses to run next to a
real radar stack, whose container names it would take.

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

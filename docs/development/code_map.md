# Code map

Where things are. The backend is one Python package, `backend/src/bgk_vuln_radar/`; paths in
the tables are relative to it. Every module starts with a docstring that says what it is for
and why it works the way it does: read that before the code.

## Where to look for which change

| You want to | Start in |
|---|---|
| fix or add a feed | `sources/<feed>.py`, then its normaliser in `normalize/runner.py` ([Recipes](recipes.md)) |
| change how a feed's records are read | the feed's function in `normalize/` (`cve5.py`, `nvd.py`, `oval.py`, `simple.py`) |
| change whether a version counts as affected | `matching/verdicts.py`; how two versions compare: `matching/versions.py` |
| change which product a software name is | `identity/resolve.py`; the built-in aliases: `identity/seeds.py`; how names are cleaned: `identity/normalize.py` |
| change what makes a finding, or what counts as news | `matching/engine.py` (its docstring lists every rule) |
| change a priority rule | `matching/priority.py` |
| change what triage allows | `triage.py`, and `triage_findings()` in `api/routes/findings.py` |
| change the Rapid7 import | `inventory/rapid7.py` (reading the export), `inventory/store.py` (writing a site's software) |
| change a mail's content | `notify/report.py` (digest, P1), `notify/news.py` (news); its wording: `notify/templates/` |
| change who gets a mail | `notify/recipients.py`, `notify/news.py` (`readers`) |
| change what the news board groups or shows | `news/stories.py` (which headlines belong together), `news/board.py` (the entries) |
| add or change an endpoint | `api/routes/<resource>.py` and its bodies in `schemas/<resource>.py` |
| change who may call what | `api/deps.py` (`site_access`), `auth/roles.py`, `core/access.py` |
| add a table or a column | `models/`, and a migration in `migrations/versions/` |
| add a setting | `core/settings.py`, `docker-compose.yml`, `.env.example` |
| change a schedule or a job | `worker/app.py`; a feed's own schedule: its connector class |
| change a page | `frontend/src/pages/` |
| change the proxy, TLS or the security headers | `nginx/templates/`, `frontend/nginx.conf` |
| change how an update is installed | `scripts/install-update.sh`, `scripts/make-release.sh` |

## The backend, package by package

### Entry points

| Module | Holds |
|---|---|
| `cli.py` | `bgk-vuln-radar <command>`: `api`, `worker`, `migrate`, `check-schema`, `create-admin`, `reset-sign-in`, `ingest`, `normalize`, `match`, `sources`, `health`, `mail`, `teams`, `openapi` |
| `api/app.py` | `create_app()`: the FastAPI application, its routers and middleware |
| `worker/app.py` | `build_app()`: every background task, its queue, its schedule and its locks; what happens to a job whose worker died (`recover_stalled_jobs`) |
| `triage.py` | what people may decide about a finding, and when an accepted risk runs out |

### `core/`: what everything else uses

| Module | Holds |
|---|---|
| `settings.py` | every setting, read from `RADAR_*` variables and secret files |
| `db.py` | the database engine and session factory (SQLAlchemy async, psycopg 3) |
| `bulk.py` | `copy_rows`, `upsert_rows`, `update_rows`: writing many rows fast |
| `access.py` | who may see which findings and software across sites |
| `audit.py` | `record()`: an audit entry and its log line |
| `security.py`, `crypto.py` | tokens, password hashing, TOTP; encryption of stored secrets (TOTP seeds) |
| `schema.py`, `dbroles.py` | the check that the database fits the models; the application role's privileges |
| `logging.py` | structured JSON logs |
| `memory.py` | the most memory the process held, for the matching's log line (`peak_mib`) |

### `sources/`: fetching (worker-egress)

| Module | Holds |
|---|---|
| `base.py` | the contract: `Connector`, `FetchContext`, `FeedRecord`, `RecordProblem`, `FeedFormatError` |
| `runner.py` | `run_connector()`: the lease, storing in batches, the cursor, the run log |
| `http.py` | `FeedClient`: HTTPS to allowed hosts only, size limits, conditional requests, retries |
| `zips.py`, `oval.py` | reading archives and OVAL files without trusting them |
| `registry.py` | `CONNECTORS`: every connector by name |
| `health.py` | whether each source is delivering, for the Sources page |
| one module per feed | `cvelist`, `nvd`, `kev`, `epss`, `euvd`, `distro_oval` (Ubuntu, Oracle Linux, AlmaLinux), `bsi_wid`, `msrc`, `rapid7_content`, `rapid7_blog`, `metasploit`, `nuclei`, `exploitdb`, `news` |

### `normalize/`: from raw records to vulnerability data (worker)

| Module | Holds |
|---|---|
| `runner.py` | `normalize()`, `NORMALIZERS` (one function per feed), `NORMALIZER_VERSIONS` |
| `cve5.py` | CVE JSON 5 records: the vulnerability, its metrics, its affected products |
| `ranges.py` | version statements of CVE records as intervals |
| `cvss.py`, `cpe.py`, `keys.py` | CVSS and SSVC; CPE names; the lookup keys products are stored under |
| `nvd.py`, `oval.py`, `simple.py` | NVD's records; distro advisories; the feeds that are one row per record (KEV, EPSS, exploits, posts, news articles) |

### `inventory/` and `identity/`: a site's software and what it is

| Module | Holds |
|---|---|
| `inventory/rapid7.py`, `runs.py`, `store.py` | the Rapid7 bulk export: download, aggregation, writing each site's software |
| `inventory/added.py` | software added by hand and from lists |
| `inventory/detections.py`, `catalog.py` | what InsightVM found on the machines; the asset groups |
| `inventory/platforms.py`, `noise.py` | platform and exposure of an entry; kinds of software a site leaves out |
| `identity/resolve.py` | `Resolver`: which product a software entry is |
| `identity/normalize.py`, `seeds.py` | canonical names; the radar's alias list |
| `identity/index.py` | `product_name`: the products the vulnerability data names |
| `identity/review.py` | a site's review queue: names that resolved to nothing |

### `matching/`: findings (worker)

| Module | Holds |
|---|---|
| `engine.py` | `match_site()`: entries, then a batch of them at a time: statements, verdicts, priority, findings and events |
| `health.py` | `overdue()`: the sites whose matching is late, for the worker's warning and the `health` command |
| `browsers.py` | the browsers, whose CVEs make findings for 60 days: the list and the reason |
| `verdicts.py` | is an installed version affected, by one statement and by all together |
| `versions.py` | comparing versions by the rules of each scheme |
| `priority.py` | P1 to P4 and the reason |
| `fixes.py` | the version that fixes a finding |
| `distros.py`, `systems.py`, `windows.py` | Linux distributions and their packages; which systems a statement is about; Windows builds |

### `notify/` and `news/`

| Module | Holds |
|---|---|
| `notify/send.py` | what mail is due: the digest, the P1 mails, the test mail; `mail_log` |
| `notify/report.py` | what a digest or P1 mail reports, and rendering it from the templates |
| `notify/recipients.py` | who gets the mails of a site or team |
| `notify/mail.py` | the messages and the SMTP relay |
| `notify/news.py` | the mail about new announcements of the news board |
| `notify/teams.py` | the same news as cards in a Teams channel (built, not in use) |
| `notify/templates/` | Jinja2 templates per mail, and `words.en.j2` / `words.de.j2` with all wording |
| `news/stories.py` | which headlines tell one story |
| `news/board.py` | the board's entries for one viewer |

### `api/`, `auth/`, `schemas/`, `models/`

| Module | Holds |
|---|---|
| `api/routes/` | one module per resource: `sites`, `teams`, `inventory`, `added_software`, `findings`, `identity`, `vulnerabilities`, `advisories`, `news`, `mail`, `sources`, `rapid7`, `rapid7_gaps` (the CVEs without a check, over all sites), `users`, `audit`, `auth`, `account`, `session`, `health`, `meta` |
| `api/deps.py` | the dependencies routes ask for: session, admin, access to a site |
| `api/middleware.py` | request ID and access log, security headers, origin check, NUL check, body limit |
| `api/rapid7_coverage.py` | what Rapid7 knows of a CVE, for findings and the lookup |
| `api/csv_cells.py` | a value as a cell of a CSV export for Excel in German; what would be a formula is defused |
| `auth/` | accounts, OIDC, sessions, the role ladder and the mapping of IdP groups |
| `schemas/` | request and response bodies, one module per resource; `common.py` has the base classes |
| `models/` | the tables, one module per group ([Architecture](architecture.md)) |
| `migrations/versions/` | one file per schema change, in order |

## The UI: `frontend/src/`

| Path | Holds |
|---|---|
| `main.tsx`, `router.tsx` | the start, and every route with its page |
| `api/client.ts` | the typed client, the CSRF header, what happens on 401 |
| `api/schema.d.ts` | the API's types, generated from `backend/openapi.json`: never edited |
| `api/session.ts`, `people.ts`, `products.ts` | queries several pages share |
| `pages/` | one component per page: `NewsPage`, `RadarPage`, `FindingsPage`, `SoftwarePage`, `MappingPage`, `LookupPage`, `SourcesPage`, `SitesPage` (with `SiteTeams`, `SiteMail`, `SiteRapid7`), `LoginPage`, `SetupPage` |
| `pages/admin/` | `UsersPage`, `Rapid7Page`, `NoCheckPage`, `NewsSetupPage`, `AuditPage` |
| `components/` | what pages share: `AppLayout` (the frame and the menu), `FindingDrawer`, `TriageForm`, `AddSoftwareForm`, `ListImport`, `QuickAdd`, `MailSettings`, `MembersEditor`, `ExternalLink`, `QueryState` |
| `lib/` | pure functions with tests: dates, findings, CSV reading, product names |
| `styles.css` | the few styles of the radar's own; everything else is Mantine's |
| `data/cwe-names.json` | the names of CWEs, built by `scripts/cwe-names.py` |

## Outside the two packages

| Path | Holds |
|---|---|
| `docker-compose.yml`, `.env.example` | the stack and its settings |
| `backend/Dockerfile`, `frontend/Dockerfile`, `frontend/nginx.conf`, `db/Dockerfile` | the three images: backend, proxy with the UI, and the official PostgreSQL image with Alpine's updates |
| `nginx/templates/` | the proxy's configuration: TLS, the security headers, the forwarding to the API |
| `db/init/` | creates the application's database role on first start |
| `scripts/make-release.sh`, `install-update.sh` | the release archive, and installing it on the host |
| `scripts/smoke-stack.sh`, `security-check.sh`, `scan-images.sh` | the checks behind `make smoke`, `make security-check`, `make audit` |
| `scripts/backup.sh`, `egress-firewall.sh`, `systemd/` | the host's backup and firewall rules |
| `scripts/checkmk-radar.sh` | a local check for the host's Checkmk agent: containers, kills for lack of memory, and the `health` command's answer |
| `scripts/dev-db.sh` | a PostgreSQL for development, without Docker |
| `backend/tests/` | the tests ([Tests](testing.md)) |
| `backend/vendor/` | the wheel of pyR7ivm |
| `.gitlab-ci.yml` | the pipeline: lint, types, tests, the generated files, the build, the scans |

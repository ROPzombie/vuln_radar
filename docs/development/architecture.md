# Architecture

The radar answers one question for each site: which published vulnerabilities affect the
software we run, and which of them first. It gets there in four steps that never change:
fetch what the sources publish, turn it into one set of vulnerability tables, compare each
site's software with them, and tell people what is new. Everything else (the UI, the mails,
the news board) reads what those steps leave in the database.

## The containers

```
Browser ─HTTPS─▶ NetScaler ─▶ proxy (nginx: TLS, CSP, static UI, /api → api)
                                 │
                                api (FastAPI) ──────────────────────▶ IdP (OIDC, optional)
                                 │ queues jobs, reads and writes data
             ┌───────────────────┴──────────────────┐
         worker (no internet)                  worker-egress (internet)
         normalise, import, match              fetch feeds, send mail
             └──────── db (PostgreSQL 18: data and job queue) ────┘
```

| Container | Runs | Reaches |
|---|---|---|
| `proxy` | nginx: TLS, the security headers, the built UI as static files, `/api/` forwarded to `api` | `api` |
| `api` | `bgk-vuln-radar api`: the HTTP API (FastAPI under uvicorn) | the database; the IdP, if single sign-on is configured |
| `worker` | `bgk-vuln-radar worker --queues maintenance,import,match` | the database only |
| `worker-egress` | `bgk-vuln-radar worker --queues ingest,notify` | the database, the feeds' hosts, the Rapid7 API, the mail relay |
| `db` | PostgreSQL 18: the data, and the job queue | nothing |
| `migrate` | `bgk-vuln-radar migrate`, once, before `api` and the workers start | the database |

`api`, `worker`, `worker-egress` and `migrate` are one image: the same Python package, started
with a different command. `proxy` and `db` are the other two images.

**Why two workers.** Everything that parses what somebody else wrote runs where it cannot
send anything out. `worker-egress` downloads feed data and stores it as delivered; `worker`,
which has no route to the internet, parses it, and parses uploaded lists and the Rapid7
export. A bug in a parser, fed by a crafted record, has no way to exfiltrate data. Mail goes
out from `worker-egress`, because the relay is on the other side too.

**Networks.** Docker networks keep the containers apart (`docker-compose.yml`): only `proxy`
is published, `edge` connects it to `api`, `backend` connects `api` and the workers to the
database, and `egress` is the only network with a way out. Which hosts `egress` may reach is
the host firewall's business (`scripts/egress-firewall.sh`) and, in the code, each
connector's own list ([Rules](rules.md)).

## The path of the data

```
 sources/            normalize/              matching/                notify/
 a connector   ──▶   a normaliser    ──▶     match_site()      ──▶    digest, P1 mail
 per feed            per feed                per site

 raw_record          vulnerability           finding                  mail_log
 ingest_run          vuln_metric             finding_event
 source_state        vuln_affected           site_match
 ingest_error        kev_entry, epss_score,
                     distro_package, …
                                    ▲
                     inventory/ ────┘  software (per site), from the Rapid7 import,
                     identity/         by hand or from a list; which product each entry is
```

1. **Fetch** (`sources/`, on `worker-egress`). A connector per feed knows where the feed is
   and how to split it into records. `sources/runner.py` runs it: one run at a time per
   source, records stored as delivered in `raw_record` (one row per record, rewritten only
   when its content changes), the cursor and HTTP validators kept in `source_state`, each run
   logged in `ingest_run`, records it had to skip in `ingest_error`. Nothing is interpreted
   here.
2. **Normalise** (`normalize/`, on `worker`). A normaliser per feed turns the raw records
   that are new since the last time into rows of the vulnerability tables. These tables are
   shared by all sites. They are derived data: a better normaliser reads the stored raw
   records again (`NORMALIZER_VERSIONS`), without fetching anything.
3. **Match** (`matching/`, on `worker`). For one site: which product is each software entry
   (`identity/`), what do the statements about that product say for the installed version
   (`matching/verdicts.py`, `matching/versions.py`), and how urgent is it
   (`matching/priority.py`). The result is the site's `finding` rows, and a `finding_event`
   for everything that is news: a new finding, one that is back, one raised to P1 or P2.
4. **Notify** (`notify/`, on `worker-egress`). The weekday digest and the P1 mails are built
   from `finding_event`, for those who asked for them.

The inventory comes in from the side. The Rapid7 import (`inventory/`) downloads the bulk
export on `worker-egress`, aggregates it on `worker` into `software` rows per site, and
people add what Rapid7 does not see by hand or from a list.

The **news board** is a small pipeline of its own on the same machinery: the connector `news`
fetches the press feeds, its normaliser fills `news_article`, and `news/board.py` works out
what the board shows on every request ([Code map](code_map.md)). It never changes a finding.

## What triggers what

Jobs run on [Procrastinate](https://procrastinate.readthedocs.io/), which keeps its queue in
PostgreSQL. All tasks and schedules are in `worker/app.py`.

| When | What | Queue (container) |
|---|---|---|
| each connector's `schedule` (a cron line in its class) | `ingest_source`: one run of the connector | `ingest` (worker-egress) |
| an ingest run stored changed records | `normalize_source` for that feed | `match` (worker) |
| a normalisation changed vulnerability data; a Rapid7 import; a change of a site's software or mapping rules | `match`: a job per site, for all sites or the one that changed | `match` (worker) |
| a matching found news; and every 15 minutes | `alerts`: the P1 mails | `notify` (worker-egress) |
| weekdays at 07:00 German time | `digest` | `notify` (worker-egress) |
| every hour at :05, within the mail hours | `news_mail` | `notify` (worker-egress) |
| daily at 05:00 German time | the Rapid7 import: download (worker-egress), then aggregation (worker) | `ingest`, then `import` |
| every 15 minutes | `normalize_pending` (what a failed job left over), `cleanup`, `check_source_health`, `check_matching` (a warning in the log for a site whose matching is overdue) | `maintenance` (worker) |
| every 5 minutes | `recover_stalled_jobs`: the jobs of a worker that died go back to the queue, a few times | `maintenance` (worker) |

Two kinds of locks keep this calm. A *queueing lock* allows one waiting job per task and
source, so a burst of feed updates queues one matching, not twenty. A *lock* allows one
running job: one matching at a time, one run per source. A job that fails is tried again
after 1, 5 and 9 minutes; after that the next schedule takes over.

Each site's matching is a job of its own under the one lock `match`. Procrastinate runs a
lock's jobs in the order they were queued and does not let one pass an earlier job that
waits for its retry. So a site's matching that failed is retried with a lower priority
(`RetryBehind` in `worker/app.py`): the sites that wait go first, and one broken site cannot
hold up the rest. A job whose worker died in its middle (an update, a kill for lack of
memory) is put back by `recover_stalled_jobs`; one that was put back `MAX_REQUEUES` times (a
matching: `MATCH_REQUEUES`) is given up with `job.abandoned` in the log, since it is the
likely reason its worker dies.

A connector's run also holds a lease in `source_state` that it renews with every batch it
stores. A run that stops renewing (its worker was stopped) is taken for dead, and the source
is free again ([A CVE, step by step](walkthrough.md)).

## The tables, by what they are for

| Group | Tables (the main ones) | Written by |
|---|---|---|
| Feed bookkeeping | `source_state`, `ingest_run`, `ingest_error`, `raw_record` | `sources/runner.py` |
| Vulnerability data, shared by all sites | `vulnerability`, `vuln_metric`, `vuln_affected`, `kev_entry`, `epss_score`, `distro_package`, `kernel_affected`, `euvd_entry`, `msrc_status`, the exploit sources' tables, the Rapid7 content's | the normalisers |
| Products | `product_name` (derived from `vuln_affected`), `mapping_rule` (a site's decisions) | `identity/` |
| A site and its people | `site`, `site_member`, `team`, `team_member`, `app_user`, `user_session` | the API |
| A site's software | `software`, `software_team`, `inventory_source`, `inventory_import`, the Rapid7 catalog | `inventory/` |
| A site's findings | `finding`, `finding_event`, `site_match` | `matching/engine.py`; triage through the API |
| Mail | `mail_subscription`, `mail_log`, `news_mailbox`, `news_announced` | the API, `notify/` |
| News | `news_article`, `news_article_cve` | the normaliser of `news` |
| Audit | `audit_log` (append-only, by a trigger) | `core/audit.py` |

The models are in `models/`, one module per group; every change of them needs a migration
([Recipes](recipes.md)).

Three properties are worth knowing before reading the code:

- **Raw records are kept, the vulnerability tables are derived.** That is why a normaliser
  can be improved after the fact, and why a feed's first normalisation after an update is
  handled as "corrections, not news".
- **A finding belongs to one site.** Vulnerability data has no site; `finding`, `software`
  and everything of a site carry `site_id`, and the API checks the caller's access to that
  site before anything else.
- **A matching writes only what it decides.** A finding's triage (status, reason, who) is
  the people's; a matching never touches it, and resolves a finding only with a reason.

## The API

`api/app.py` assembles a FastAPI application from one router per resource
(`api/routes/`). Around every route (`api/middleware.py`): a request ID and an access log
line, the security headers, a check of `Origin` on everything that changes state, a refusal
of NUL bytes, and a limit on the body's size.

Authentication is a server-side session behind an `HttpOnly` cookie
(`auth/sessions.py`); sign-in is a local account with password and TOTP, or OIDC
(`auth/oidc.py`). The dependencies in `api/deps.py` are what a route asks for:

| Dependency | Gives | Refuses |
|---|---|---|
| `Auth` | the signed-in user with their roles (`AuthContext`) | no session: 401; a write without the CSRF token: 403 |
| `AdminAuth` | the same | anyone who is not an admin: 403 |
| `site_access("viewer" \| "analyst" \| "owner")` | the site of `/api/sites/{slug}/…` and the caller's role in it (`SiteAccess`) | a site the caller has nothing to do with: 404, like one that does not exist |

Request and response bodies are Pydantic models in `schemas/`. They are the API's contract:
`backend/openapi.json` is generated from them, and the UI's types from that
([Recipes](recipes.md)).

## Who may see what

There are three levels: admins (everything), roles in a site (`owner`, `analyst`, `viewer`:
the whole site), and roles in a team (the software the team owns, and its findings).

- A route under `/api/sites/{slug}` gets its `SiteAccess` and, if it lets team members in
  (`teams=True`), limits what it shows to their teams' software unless they have a role in
  the whole site.
- A question across sites ("does this CVE affect us?", the lookup, the news board and its
  mail) uses the one rule in `core/access.py`: `visible_findings` and `visible_software`
  return a filter for whole sites the viewer has a role in, and their teams' software
  elsewhere.

## The UI

A single-page application in `frontend/` (React, TypeScript, Mantine, TanStack Router and
Query), built into static files that `proxy` serves. It talks to the API on the same origin
through a typed client (`src/api/client.ts`, types generated into `src/api/schema.d.ts`).
The session cookie is not readable by scripts; the CSRF token lives in memory only. The
Content Security Policy allows no inline scripts or styles, which the UI is built for.

`src/router.tsx` lists the routes, `src/pages/` has one component per page,
`src/components/` what several pages share, `src/lib/` the pure functions (with tests).

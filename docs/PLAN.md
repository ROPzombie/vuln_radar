# Plan: `bgk_vuln_radar` — SBOM-driven 24h vulnerability radar (web app)

## Context

BGK IT wants every piece of software in its inventory (SBOM, e.g. the Rapid7 InsightVM export
`r7_ivm/graphQL/bga_all_sbom.csv`) checked continuously against all vulnerabilities published or
changed in the last 24 hours, across all relevant vulnerability databases, with results in a secure
browser UI. Outcome: an **early-warning radar that complements Rapid7**. It flags "a new CVE affects
software we run" before scanner checks exist, explains why it matched, and ranks by exploitation
evidence.

**VulnRadar** (`VulnRadar/`, MIT) is a reference, not a base. It is a GitHub Actions batch job that
writes JSON/Markdown and rescans 5 years of CVEs on every run. It matches vendor/product names only by
two-way substring (`vulnradar/parsers.py:matches_watchlist`), where an empty CVE vendor matches every
watchlist entry, and it never evaluates versions.

Facts that shape the design (all checked live on 2026-10-22):
- **Volume:** 548 CVEs were published and 3,645 modified (NVD) in 24 h.
- **NVD is no longer a usable product source.** Only **2 of the 548 new CVEs had NVD CPE
  configurations** (446 "Received", 59 "Deferred"). Since 2026-04-15 NVD enriches only prioritized
  CVEs. Product data must come from CNA records (CVE 5.2 `affected[]`, `cpeApplicability`), CISA ADP
  Vulnrichment, OSV and CSAF. NVD only adds data where it exists.
- **CVE List V5 feeds** (GitHub releases, about 25 a day):
  - an hourly delta ZIP, cumulative since 00:00 UTC (up to about 600 KB by the evening)
  - an `at_end_of_day` delta with the whole day, which closes the day boundary
  - a 640 MB midnight baseline (a ZIP inside a ZIP; 711 MB unpacked)
  - a rolling 30-day `cves/deltaLog.json` (31 MB), not needed thanks to the end-of-day delta
  - CVE program funding was secured in March 2026.
- **Microsoft CVE records can't be range-checked.** They state `lessThan:
  "https://aka.ms/OfficeSecurityReleases"`. The fixed builds are only in the MSRC CVRF API v3.0.
- **Rapid7 BGA SBOM CSV** (`Asset Count, Family, Product, Vendor, Version`, 3,210 rows):
  - 1,930 rows are SUSE RPMs with vendor `Linux`, distro versions (`2.26.2-3.28.2`) and no distro
    name, all from **one** SLES 15 SP2 host at BGA; not representative of the Linux estate.
    Matching distro packages against upstream versions would produce false positives, because
    distros backport fixes into older version numbers.
  - Vendor strings are inconsistent: `Dell` / `Dell Inc.`, `Intel(R) Corporation`, `Google\Chrome`.
  - Some product names are German (`NVIDIA Grafiktreiber`).
  - Windows installer versions differ from upstream (`Python 3.14.0 …` → `3.14.150.0`).
  - It includes browser extensions without a vendor.
  - Every row has an asset count, which can weight impact.
- **Rapid7 software export of the whole estate** (`assets-software-20261022-1316.csv`, a snapshot:
  it changes with every new site, and it never contains systems outside Rapid7 such as appliances):
  - Columns `Program, Type, CPE, Instances`; 25,220 rows, 639,846 installations.
  - `Program` holds vendor, product and version in one string (`Imprivata, Inc. Imprivata Agent
    23.3.000.14`); Linux packages are prefixed with `Ubuntu`, `Debian` or `Linux`.
  - **Linux is mostly Ubuntu (22.04, 24.04), AlmaLinux 9 and Oracle Linux 9**, plus Debian 13; the
    SUSE rows (1,947, one instance each) are the single BGA host.
    - Ubuntu: 5,428 rows, a release marker (`ubuntu0.22.04`) in only about 1,000 of them.
    - Debian: 2,711 rows, 585 with `+deb13u…`.
    - `Linux` RPMs: 79 marked AlmaLinux (`.el9_7.alma.1`), 355 marked Oracle (`.0.1.el9`, UEK);
      2,376 plain `.el9` packages could come from either. Without the OS of the systems they
      were seen on, the distro cannot be told apart, so this export alone cannot be matched
      exactly.
  - `Type` flags noise: 1,085 Microsoft Store packages ("Application Management"), 278 browser
    add-ons; 22,403 rows have no type.
  - `CPE` (747 rows, CPE 2.2) is unreliable: 585 distro packages such as `python3-six` carry
    `cpe:/a:python:python:3.0`, which would match every CPython CVE. CPEs from Rapid7 are hints,
    never keys.
- **Rapid7 Bulk Export API** (GraphQL, EU region, Parquet; wrapped by pyR7ivm): every export
  covers the whole organisation and is refreshed once a day. The `asset` table (part of the
  vulnerability export) has assetId, host name, IP, OS family/vendor/product/version, `osType`
  (server/workstation), and the machine's Rapid7 sites, asset groups and tags, by name. The
  software export's `asset_software` table joins on assetId. Per machine, the distro and its
  release are known exactly, so the radar uses this export to learn each package's platform,
  then keeps only the software. Schema as of 2026-10-23 (BGK: 6,434 machines, 639,908
  installations, one Parquet file per table):
  - `asset_software`: `orgId`, `assetId`, `vendor`, `product`, `version`, `family` (e.g.
    "Intune Store App"), `type` (e.g. "Application Management"), `certainty` (0–1). Vendor,
    product and version come separately, so the API path needs no splitting of a combined
    "Program" string; there is no CPE column.
  - `asset`: `orgId`, `assetId`, `agentId`, `awsInstanceId`, `azureResourceId`, `gcpObjectId`,
    `mac`, `ip`, `hostName`, `osArchitecture`, `osFamily`, `osProduct`, `osVendor`, `osVersion`,
    `osType`, `osDescription`, `riskScore`, `sites` (list of names), `assetGroups` (list of
    names), `tags` (list of name and tagType).
- **Rapid7 asset groups, not Rapid7 sites:** an asset group is a definition of machine properties
  (domain, IP range, OS, …), usually dynamic. A Rapid7 site is a scan configuration; machines
  with the Insight Agent usually sit in the "Rapid7 Insight Agents" site wherever they are.
  Locations and teams are therefore selected by asset group.
- **Distro coverage:** OSV has Ubuntu, AlmaLinux, Debian, Red Hat, Rocky and SUSE advisories, but
  **not Oracle Linux**. Oracle publishes ELSA as OVAL, daily
  (`linux.oracle.com/security/oval/com.oracle.elsa-ol9.xml.bz2`, about 3.5 MB).
- **Conventions to follow:**
  - Deployment as in `r7IVMopenwebUI/docker-compose.yml`: digest-pinned nginx-unprivileged TLS
    proxy (since 2026-11-26 the official nginx image, run without root by `frontend/Dockerfile`:
    the unprivileged image lagged behind nginx's security release); read-only, `cap_drop: ALL`, `no-new-privileges` containers; Docker secrets; systemd
    timers; NetScaler in front. There is no corporate proxy: outbound HTTPS goes direct, limited
    by host firewall rules.
  - Python tooling as in `rapid7-bulk-export-mcp/pyproject.toml`: uv, ruff, bandit,
    pytest+hypothesis.

**Scope v1:**
- **Sites** (central hosting `bgk`, BGA in Bremen, …), strictly separated: there is no central patch
  management, and one site must not see another's state of new CVEs.
- **Teams** inside a site, each owning the software of the machines in its Rapid7 asset groups
  (e.g. Linux servers, Windows clients, DMZ). Team members see only their own software and its
  CVEs (section 3).
- **Software, not systems:** the radar lists CVEs for each site's software stack, from the
  **Rapid7 Bulk Export** (selected by Rapid7 asset groups; a new site starts empty) and file
  imports (CSV, later CycloneDX/SPDX), plus **software added by hand in the UI** for what Rapid7
  never sees: appliances such as NetScaler, firewalls, hypervisors, SaaS, OT. It never lists
  servers.
- delta ingestion from all relevant sources, including **Exploit-Index** for PoC/exploit intelligence
- version-aware, explainable matching
- prioritization
- radar, triage and notifications
- hardened on-prem deployment

**Not in scope:** host scanning, patch deployment.

## Architecture

```
Browser ─HTTPS─▶ NetScaler ─▶ proxy (nginx: TLS, security headers, static SPA, /api → api)
                                 │
                                api (FastAPI) ──────────────────────────▶ IdP (OIDC only)
                                 │ enqueue jobs / read
             ┌───────────────────┴───────────────────┐
         worker (NO egress)                    worker-egress
         SBOM import · identity · match · score     feed ingestion · send notifications
             └──────────── db (PostgreSQL 18, internal network, also the job queue) ─┘
                                                       │ HTTPS direct (no internal targets), host allowlist
                                                       ▼
   cvelistV5 · NVD · KEV · EPSS · OSV · Oracle OVAL · EUVD · BSI WID/CSAF · Exploit-Index · MSRC
   Rapid7 bulk export (inventory, detections) · InsightVM vulnerability content · Metasploit
   module metadata · Rapid7 blog RSS · Teams/SMTP
```
- **Same origin.** The SPA and `/api` are served from one host, so no CORS is needed. The api never
  fetches user-supplied URLs.
- **Split workers.** The container that parses untrusted uploads has no internet access. The container
  with internet access only handles feeds and outgoing notifications. Procrastinate queues route the
  jobs (`import`, `match`, `score` vs. `ingest`, `notify`).
- **Estimated sizing:** 4 vCPU, 16 GB RAM, ≥ 50 GB disk. The full CVE and NVD corpus with history is
  about 15–20 GB in PostgreSQL.

## Tech stack

| Layer | Choice |
|---|---|
| Backend | Python 3.14, FastAPI, Pydantic v2, SQLAlchemy 2 (async, psycopg 3), Alembic. Python because all existing tooling and VulnRadar are Python, and the libraries below exist only there. |
| Jobs | Procrastinate (PostgreSQL-backed: periodic tasks, retries, locks), so no Redis or broker |
| HTTP | httpx (timeouts, proxy from env, streamed bodies with byte caps), tenacity, per-source rate limiter |
| Domain libs | univers (version ranges, `vers`; deb and rpm version rules), packageurl-python, pyarrow (Rapid7 Parquet), cvss (v2/3/4), rapidfuzz, cyclonedx-python-lib, spdx-tools, defusedxml, ijson (streamed parsing of large feeds such as Exploit-Index `all.json`); gocsaf `csaf_downloader` (BSI reference tool: CSAF discovery, ROLIE, hash and signature checks) |
| Auth | OIDC (code flow + PKCE, httpx + joserfc) handled server-side, so the browser holds no tokens; server-side sessions; break-glass local admin (argon2-cffi + pyotp TOTP) |
| Frontend | React 19 + TypeScript strict + Vite; TanStack Router/Query/Table; Mantine (CSS modules, works under a strict CSP) + Mantine Charts; typed client generated from OpenAPI (openapi-typescript + openapi-fetch). Ships as static files, so no Node runs in production. |
| Tooling | uv with hash-pinned lock; pnpm with frozen lockfile and `minimumReleaseAge`; ruff (+ bandit rules); mypy strict on core modules; pytest, hypothesis, respx, testcontainers; Vitest, Playwright |
| Ops | Docker Compose; structlog JSON logs → journald → Splunk; Prometheus metrics (internal only); source-health page |

## Vulnerability sources

| Source | Adds | How the delta is fetched | Interval | Auth |
|---|---|---|---|---|
| CVE List V5 (`CVEProject/cvelistV5`) | CVE 5.2 records: CNA `affected[]` (vendor, product, packageName, collectionURL, versions, defaultStatus), `cpeApplicability`, CVSS 4.0/3.1, CWE, references. Also the **CISA ADP Vulnrichment** container (SSVC; fills missing CVSS/CWE/CPE). | Each hour, the latest delta of every day since the cursor (for finished days the end-of-day delta). The midnight baseline on the first run, after a gap of more than 3 days, or when a day lacks its end-of-day delta (implemented). | 1 h | GitHub token (optional, rate limit) |
| NVD API 2.0 (`services.nvd.nist.gov`) | NVD's own CVSS metrics (source `nvd@nist.gov`; the CNAs' come with the CVE list), CPE configurations where NVD analysed the CVE, vulnStatus. Checked 2026-10-26: 414,379 records sorted by publication; a page of 2,000 is 11 MB and takes 25 to 40 s; a two-hour window held 359 changes. Records now also carry the CNA's `affected` data (a copy of the CVE record's): left out, with descriptions and references; a quarter of the size remains. | The first run walks the whole list (about 2.5 h) and saves its progress with each stored batch, so a failed walk resumes; later runs read `lastModStartDate`/`lastModEndDate` windows since the last run with one hour of overlap, their pages overlapping by 100 records (a record changed during the read leaves the window and the rest move up); a gap of more than 30 days is walked again. Pauses of 0.7 s with a key, 6.5 s without (50 or 5 requests per 30 s). | 2 h | API key (free), header `apiKey` |
| CISA KEV | Known exploitation, due date, ransomware use | Conditional GET (ETag), diff on `dateAdded` | 1 h | – |
| FIRST EPSS | Exploit probability and percentile | Daily CSV (about 395,000 rows), conditional GET, the score date as cursor. Kept: the current score and the one before the last change; spikes become events on findings (a full daily history would be about 140 million rows a year). (implemented) | 6 h | – |
| **Ubuntu OVAL** (Canonical, `com.ubuntu.<codename>.cve.oval.xml.bz2`) | Per CVE and release: the source packages with their installed (binary) package names, the fixed version, or "might be affected, no fix yet" (Ubuntu's needs-triage, needed and deferred), Ubuntu's priority and USNs. Kernels: per kernel (`linux`, `linux-hwe-6.8`, `linux-aws`, …) the running kernel's release pattern and the fixed ABI. Checked 2026-10-25: 22.04 has 38,821 CVE definitions, 12.5 MB compressed, 309 MB of XML, 33 s to parse; about 60 kernels with 866,000 (kernel, CVE) pairs. (implemented) | Conditional GET per release in use; streamed bz2 (cap 64 MB) into defusedxml `iterparse` (cap 1 GB); records per CVE plus the release's catalogue of packages and kernels | 6 h | – |
| **Oracle Linux ELSA OVAL** (`com.oracle.elsa-ol<N>.xml.bz2`) | Per advisory: CVEs, binary RPMs and their fixed builds, severity; UEK kernels limit a fix to their version stream ("5.15.0"). A file also carries advisories of other releases: only builds tagged for the release (`el9`, `el9_6`, `el9uek`) are kept. 3.5 MB, 2,276 advisories for ol9. (implemented) | as above, per release in use | 6 h | – |
| **AlmaLinux OVAL** (`org.almalinux.alsa-<N>.xml.bz2`) | Per advisory (ALSA, with the RHSA): CVEs, binary RPMs, fixed builds (often one per minor release, el9_5 and el9_6). 1 MB, 1,882 advisories for 9. (implemented) | as above | 6 h | – |
| OSV.dev (phase 2, with CycloneDX/SPDX) | Exact version ranges for open-source ecosystems (PyPI, npm, Maven, Go, crates.io; includes GHSA, PyPA, RustSec). Not used for distro packages: its Ubuntu and Debian records name source packages, not what Rapid7 reports, and Ubuntu's archive is 791 MB | Stream an ecosystem's `modified_id.csv` (newest first) back to the cursor; fetch changed IDs only for ecosystems that occur in the inventories | 1 h | – |
| ENISA EUVD (done 2026-10-27) | EUVD IDs per CVE, `exploitedSince` (exploited: all of KEV and 16 more) | `/api/search` pages of 100 (public; the radar's User-Agent): the first load walks all 413,797 records, 300 pages a run two seconds apart (ENISA answered 403 after 433 pages at 1.6 s on 2026-10-27; throttling ends a run early, the next goes on), about a day and a half; later runs the records updated since the day the last run began; a record keeps the EUVD ID, its CVEs and `exploitedSince` | 2 h | – |
| BSI CERT-Bund WID (CSAF trusted provider; done 2026-10-27) | German advisories (WID-SEC-W-…), product trees, fixed versions, remediation. Checked 2026-10-27: 14,337 advisories since 2022 (about 100 KB each, the Linux kernel's up to 0.4 MB), about half with version ranges ("Securepoint UTM <14.1.9.2"; appliances that carry a kernel name its CVEs, "Dell Secure Connect Gateway <5.36.00.16"); only "known affected", no fixed lists or remediations | `changes.csv` of the TLP WHITE directory (0.8 MB, newest first) instead of the ROLIE feed (48 MB); the first load walks all, 600 a run, hourly (about a day), counting as loading (baseline); a range "<X" names the fix X; like NVD's, BSI's statements decide only with a version; signatures not checked yet | 1 h | – |
| CSAF providers from the BSI aggregator (Red Hat, Siemens, Schneider, ABB, CISA, …) | Vendor product status and fixes | Same CSAF connector, toggled per provider | 6 h | – |
| ~~Exploit-Index~~ (not used, decided 2026-10-27) | GitHub links per CVE with a trust tier; its *Verified* tier is mostly data mirrors (see section 6), so it tells no exploits | – | – | – |
| **Nuclei templates** (done 2026-10-27) | ProjectDiscovery's template per CVE (4,534 CVEs): a public exploit (P2) | `cves.json` in projectdiscovery/nuclei-templates (2.2 MB, one JSON object a line), conditional GET | 1 h | – |
| Direct exploit feeds (done 2026-10-27/29): Metasploit metadata, Nuclei `cves.json`, Exploit-DB `files_exploits.csv` (an entry of type `dos` is listed but raises no priority; unverified entries count, marked) | The signals straight from the source | Conditional GET + diff | 1–6 h | – |
| **InsightVM vulnerability content** (Cloud Integration API v4, `POST /vm/v4/integration/vulnerabilities`, through pyR7ivm `ivm.vulnerabilities.search`) | Which CVEs InsightVM/Nexpose can detect. Per definition: Rapid7 vulnerability ID, title, CVEs, dates added, modified and published, severity, CVSS, categories (such as `CISA KEV`, `Exploited in the Wild`, `Rapid7 Critical`) and exploits (Metasploit modules and ExploitDB entries with rank and skill level). Probed on 2026-10-25: 548,939 definitions, often several per CVE (24 name log4j's CVE-2021-44228, one per distribution or product); search results carry the CVEs, as a comma-separated string, so no request per record is needed (`GET …/vulnerabilities/<id>` answers 404 anyway); no rate-limit headers. Only these fields are stored; description, references, links and the PCI and CVSS component fields make up most of a record, and the texts come from CVE List anyway. | In slices by modification date, page by page. Paging through the whole catalog ended early (first run on 2026-10-25: 404,359 of the 548,939 the API counts, sorted by ID or not). Two reasons, found on the second run: the API counts definitions it never returns (on 2023-01-27, a day of bulk edits, 23,809 of 23,829; 11 of 11 the two days after; retired checks, presumably; single ones elsewhere), and a page that holds nothing else comes back empty, which pyR7ivm's iterator takes for the end: two of log4j's VMware definitions, fine in a direct search, were lost behind such pages. So each slice is counted with a one-record search, halved while it holds more than 10,000 (the API pages by number up to there), and its pages are requested by number, sorted by ID, empty ones included and a short one twice; a single day with more (bulk edits: 362,658 definitions were modified in 2026, 109,741 in 2025, the years before 1 to 31,247 each; every definition has a modification date) is sliced by publication date the same way, and its definitions without one come with a walk over the whole day. What the API counts and never delivers is one problem of the run; no retry can fetch it, so the cursor moves on. Later runs: `modified` from two days before the last complete run on (`modified` is a date at midnight UTC, and a definition changed later on a day already read carries that day's date): about 2,000 changes a day, a few pages. The `added` filter is unusable: it matched 548,927 definitions for the last 7 days. | 6 h | Rapid7 API key (the existing one, worker-egress only) |
| **Rapid7 detections** (Bulk Export vulnerability export, through pyR7ivm) | Which CVEs InsightVM has found on each site's and team's machines: CVE, Rapid7 vulnerability ID, number of machines, first found. Aggregated like the software; no machine data kept. | The import already creates the vulnerability export daily and downloads its `asset` table; it also downloads `asset_vulnerability`. Probed on 2026-10-25: the export is ready after about 6 minutes; 6 Parquet files, 362 MB a day, 2 million rows each, one row per machine, vulnerability, check and port (26,469 vulnerability IDs and 37,823 check IDs in the first file); `cves` is a list of strings, filled in 99.8 % of the rows, up to 17 per row. Only `assetId`, `vulnId`, `cves` and `firstFoundTimestamp` are read, batch by batch. `proof`, `description` and `title` (three quarters of the bytes), ports and host data are never decoded, and the files are deleted after the import like the others. The staging volume needs about 0.4 GB more while the import runs. | daily, with the inventory import | Rapid7 API key |
| **Metasploit module metadata** (`rapid7/metasploit-framework`, `db/modules_metadata_base.json`, BSD-3-Clause, 11.3 MB, regenerated automatically in the repository) | Metasploit modules per CVE: name, type (exploit, auxiliary, post), rank (600 excellent to 0 manual), whether the module has a check method, disclosure date. Checked 2026-10-25: 7,217 modules, 3,129 of them name 3,200 CVEs (references are strings such as `CVE-2007-4387`), 1,543 of those with a check method; an automatic commit updates the file almost daily. | Hourly: conditional GET with the ETag of `raw.githubusercontent.com`; if it changed, parsed whole (11 MB, 64 MB cap), one record per module that names a CVE (the stored hashes tell the changed ones); a list with more than 10 % fewer such modules than the last is refused as damaged | 1 h check | – |
| **Rapid7 blog RSS** (`www.rapid7.com/rss.xml`, RSS 2.0, ~370 KB) | Rapid7 Emergent Threat Response (ETR) write-ups and Rapid7's own vulnerability disclosures, with their CVE IDs and links. Other categories (Metasploit wrap-ups, research, product news) are skipped; the module metadata covers new modules sooner. | Conditional GET (`If-Modified-Since`; the feed sends Last-Modified, no ETag), 2 MB cap; control characters that XML forbids occur in post texts and are removed, then defusedxml. The feed holds only the latest 20 posts (about 2.5 weeks); items by category allowlist (`Emergent Threat Response`, `Vulnerability Disclosure`, `Rapid7 Disclosure`; 10 of 20 on 2026-10-25). The description is the whole post (up to 76 KB), and Rapid7's own disclosures name their CVEs only there: CVE IDs from title and description. Only guid, title, link, date, categories and CVE IDs are stored, not the text. | 1 h | – |
| NVD CPE dictionary (Products API) | Candidate CPEs for identity resolution | `lastModStartDate` | weekly | API key |
| MSRC CVRF API v3.0 (done 2026-10-27) | Microsoft fixed builds and KBs per product. Checked 2026-10-27: Microsoft's CVE records name the same builds for Windows, .NET, SQL Server and Office (no KB); Chromium's CVEs name Chrome only, while MSRC names Edge with its own build (705 in October 2026); Microsoft 365 Apps get a link in both. The radar keeps Edge's fixes and Windows' with their KB | Monthly documents of the last 12 months, read again when `CurrentReleaseDate` changes (about 30 MB each, parsed whole) | 6 h | – |

Not separate connectors:
- GHSA, because OSV already includes it.
- Vulnrichment, because it arrives inside the CVE records.
- VulnCheck KEV, which needs an account (optional later).

Not used: the **Rapid7 Vulnerability & Exploit Database website** (`www.rapid7.com/db/`). It has no
API and no feed, and its terms of use forbid using, copying or downloading its content without
Rapid7's written permission. Everything it shows comes from licensed or open sources instead: the
InsightVM vulnerability content ("covered by Rapid7"), the Bulk Export (found on our machines) and
the Metasploit metadata (modules). The UI only links to a CVE's page there
(`https://www.rapid7.com/db/vulnerabilities/<cve-id in lower case>/`); the radar never fetches it.

**Egress allowlist** (enforced per connector by the application; the same list serves a perimeter
firewall that filters by destination; there is no corporate proxy): kept in
[DEPLOYMENT.md, "Firewall requirements"](../DEPLOYMENT.md#firewall-requirements), with each
host's purpose and the phase that needs it.

## Core pipeline

### 1. Ingestion (`sources/`, runs on worker-egress)
- **Connector contract** (`sources/base.py`): `fetch_changes(cursor)` yields
  `RawRecord(source, source_id, modified, payload)` and returns the next cursor.
  - The cursor lives in `source_state` and advances only after the batch has committed.
  - Time-based cursors overlap the previous run by 15 minutes.
  - Upserts are keyed by (source, source_id) with a payload SHA-256, so re-runs are idempotent.
- **Raw payloads are kept** (JSONB), so normalization and matching can be re-run after improvements
  without downloading again.
- **Robustness:**
  - Records that fail to parse are quarantined (`ingest_error`) instead of failing the run, and
    so are records PostgreSQL cannot store: a NUL character or an unpaired surrogate in the
    JSON, an ID longer than 200 characters. Problem texts and failure messages are cleaned the
    same way. Otherwise one such record would fail its batch on every run, and the feed would
    never get past it.
  - A run holds its source with a lease that every stored batch renews (15 minutes, 30 for the
    CVE List V5 baseline, which is downloaded and unpacked first). The lease and the run's log
    entry are written in one transaction, and the run records the queue job that does it. A run
    that stops storing is presumed dead; the next run marks it interrupted and goes ahead. An
    interrupted run counts as a failure of its source, so a worker that keeps dying in the
    middle of a run shows on the Sources page.
  - Jobs of workers that died, stopped by an update or a restart in the middle of a job, go
    back to the queue: every 5 minutes the worker looks for jobs whose worker has sent no
    heartbeat for 2 minutes. Such a job would otherwise keep its lock and block every later
    job with that lock, the hourly runs of its feed included (found on 2026-10-25). The feed
    run of such a job is marked interrupted and its source freed at once, but only if that
    run still holds the source: a run started since (on the command line, after the lease ran
    out) keeps it. A Rapid7 download in progress is marked interrupted the same way.
  - Rapid7 downloads and imports share the job lock `rapid7`, which keeps the queue order: a
    download queued during another one ("Sync now", or the schedule) runs before the other
    one's import. It leaves the staged files of runs whose import still waits, and removes
    only those of runs that ended.
  - Retries use backoff with jitter; each source has a circuit breaker. A failed job is retried
    after 1, 5 and 9 minutes, then the schedule takes over (2026-10-26: exponential waits had
    grown to 60 hours, and the waiting job's queueing lock kept "Run now" and the schedule out);
    "Run now" starts a waiting retry at once.
  - Responses have size caps.
  - ZIP members are read one at a time with a cap on decompressed size, never extracted to disk;
    the one exception is the inner archive of the CVE baseline, copied with a cap to a staging
    volume of worker-egress.
  - CSAF hashes and signatures are verified.
- **Source health:** last success, lag, and records per run compared with the 7-day median (only
  for feeds that deliver full snapshots). Admins get an alert if a source is stale (more than 2×
  its interval) or suspiciously empty, because feeds break silently. A source that never
  succeeded counts as failing from its first failed run on, and a run in progress shows as
  "running since".
- **No separate bootstrap:** the first CVE List V5 run loads the baseline, and KEV and EPSS are
  loaded whole on every change anyway; NVD's first run walks its whole list through the API
  (`nvd.nist.gov`'s yearly files would need another firewall rule).
- **Normalisation follows each run, and nothing is lost:** each feed remembers the latest ingest
  run whose records are normalised (`source_state.normalized_through`). A run that stored new
  or changed records queues a normalisation on the worker without internet access (queue
  `match`); it takes everything newer up to the latest *finished* run. Every 15 minutes the
  worker queues whatever is left over, after a failed job, or records stored before an update
  brought their normaliser (all of them are due then). `bgk-vuln-radar normalize <feed>`
  queues one over all stored records after an improvement. All of them run as jobs under one
  lock per feed: two at once would replace the same rows side by side.

### 2. Normalization (`normalize/`)
- **Canonical `Vulnerability`**, merged by CVE ID.
  - Aliases: EUVD-, GHSA-, OSV IDs, WID-SEC-. Records without a CVE keep their own ID.
  - Fields: English text, state (published/rejected), dates per source, CWE, references (http/https
    only).
  - Metrics from every source, each with provenance. The displayed score prefers CNA 4.0 > CNA 3.1 >
    CISA-ADP > NVD.
  - SSVC, KEV, EPSS (current and previous score), and exploit signals.
- **`AffectedEntry`** (`vuln_affected`, one row per lookup key) = key + ranges + quality:
  - key types: `cpe` (vendor:product), `purl` (type/namespace/name), `vp` (normalized vendor+product),
    later `csaf` (product)
  - ranges as intervals: a status (affected, unaffected, unknown), a version scheme (semver,
    maven, pypi, generic, ...) and either an exact version or bounds (≥, >, <, ≤). Easier to
    inspect and test than `vers` strings; univers compares the versions at match time.
  - a quality of `range`, `all` (every version), `unparseable` (some statement not understood,
    e.g. Office's `lessThan: https://aka.ms/...` or Oracle's `versionEndIncluding: b32`; matches
    are only probable) or `missing`; what is not understood is never guessed, the reason is kept
  - `defaultStatus`, origin (CNA, an ADP, `cpeApplicability`) and feed; each feed replaces only its
    own rows
- **Range converters**:
  - CVE 5 `versions[]` (`version`, `lessThan`, `lessThanOrEqual`, `changes`, `status`,
    `versionType`)
  - `cpeApplicability` and NVD `configurations` (versionStart/End Including/Excluding)
  - OSV `ranges` (SEMVER and ECOSYSTEM events)
  - CSAF `product_status` + product tree (`product_version_range`, CPE/PURL helpers)

### 3. The software stack of a site, and its teams (`inventory/`, `sbom/`, `identity/`; parsing runs on the worker without egress)

**The radar lists software, never systems.** It is an early warning: "a new CVE affects software
that this site runs", for each site's software stack plus the software its users add. Which hosts
carry the package is the scanner's question (Rapid7). Data about systems is used only during an
import, to work out a package's distro, platform and exposure, and is then dropped.

**Sites and teams.**
- A **site** is a location or independent unit: central hosting (`bgk`), BGA in Bremen (`bga`), and
  whatever joins later. It is the hard boundary: its software, imports, findings, triage, rules,
  routes and audit trail are visible to its members only. The one exception are **admins: they see
  everything**, every site and every team, and they get cross-site views (implemented in phase 0).
  Vulnerability data itself (CVEs, KEV, EPSS, exploits) is public and shared.
- A **team** belongs to one site and owns part of its software stack, for example Linux, Windows
  clients, Windows servers, network/DMZ, databases, OT. **Team members see only the software their
  team owns and the findings for it.** What a team owns is its **scope**:
  - **Rapid7 asset groups:** the team owns the software found on those of the site's machines
    that are in its groups, e.g. team Linux = asset group "BGK Linux servers". The properties
    that define a group (domain, IP range, OS, …) are kept in Rapid7; the radar only names the
    groups. Site owners choose among the groups that occur on their site's machines, with
    machine counts from the last import, so they never see other sites' groups. Evaluated
    during each import: afterwards nobody knows which machine a package came from.
  - software a team member adds by hand belongs to that team; a file import names its team when
    it is uploaded.
- The same software can belong to several teams (OpenSSL for Linux and for middleware). They share
  one finding and see which team triaged it.
- **Roles** (teams, members and roles implemented, IdP grants `team:<site>:<team>:<role>`
  included): site owner (manages teams, scopes, members, routes; sees the whole site); site viewer
  or analyst (the whole site, e.g. the site's security officer); team viewer or analyst (the
  team's software only); admin (everything: every site and team, cross-site views; manages sites,
  members and teams).
- **Nothing falls through:** software on machines in none of the site's team groups, and manual
  or imported software without a team, appears for the site owners as "unassigned software",
  and its findings in their radar and digest, until a team covers it.

**A software entry** is the site, vendor/product/version as reported, platform, exposure, the
number of installations (in total and per team) and its sources, e.g. "Apache httpd
2.4.58-1ubuntu8.8, Ubuntu 24.04, internet-facing, 3 installations". Platform and exposure are
attributes, not links to systems.

**Inventory sources per site.** The stack is never one file: it is the sum of sources, each replaced
only by a newer run of itself. Every source is a snapshot that changes as sites join and systems
come and go.
1. **Rapid7 Bulk Export** (phase 1; through pyR7ivm on worker-egress, parsing on the worker
   without egress):
   - **A new site starts empty.** An admin selects its Rapid7 **asset groups**, the dynamic groups
     that describe the location (e.g. "BGA Bremen"). Only admins: the selection decides whose
     software a site sees. Site owners see the selection but cannot change it. A site may also
     do without Rapid7 (file imports and software added by hand only).
   - **Preview before the first import:** machines matched, how many with a software list (agent
     or credentialed scan) and how many with only an OS fingerprint, the resulting software
     entries, and machines that are also in another site's selection (allowed, but shown).
   - **The first import is the baseline:** existing CVEs are listed, without alerts.
   - **Daily run** at 05:00, before the 07:00 digest (Rapid7 refreshes the data once a day), plus
     "sync now" for admins. One run serves all sites:
     - worker-egress requests the software export (`asset_software`) and the vulnerability
       export, of which only the `asset` table is downloaded. pyR7ivm sends the GraphQL calls,
       waits for the exports, renews the presigned links (valid 15 minutes) and reuses an export
       that is already running; it is synchronous, so it runs in a worker thread. The Parquet
       files go to a staging volume shared only by the two workers.
     - the worker without egress reads only the columns it needs, `asset_software`: `assetId`,
       `vendor`, `product`, `version`, `family`, `type`, `certainty`; `asset`: `assetId`, the
       `os*` fields and `assetGroups`. Never `hostName`, `ip`, `mac`, `agentId` or the cloud
       IDs. Then it aggregates per site and deletes the files.
     - `type` and `family` feed the noise filters ("Application Management" / "Intune Store
       App" are Microsoft Store apps); rows below a `certainty` threshold (default 0.8) count
       as *probable* only.
   - **Aggregation:** per site, the machines in its asset groups. Their software is grouped into
     entries by vendor, product, version, platform and exposure, with the number of
     installations in total and on each team's machines. Machine IDs, host names and IP
     addresses are dropped; no table holds systems.
     - **platform** = the machine's OS release, which distro packages need; `osType`
       (server/workstation) stays as a label
     - **the OS itself becomes an entry** (e.g. "Microsoft Windows Server 2022, build …"):
       Rapid7 records it on the machine, not as software, and Patch Tuesday CVEs hit it. The
       same goes for firmware fingerprints of appliances that Rapid7 scans.
     - **exposure** from asset groups as well: admins map groups to exposures (e.g. "DMZ" →
       `dmz`, "Internet facing" → `internet-facing`); a machine in none of them is `unknown`.
       Done 2026-10-27: a changed exposure moves an entry in place (findings and triage stay);
       after a change of the groups' exposures the matching brings no news of what moved, a
       machine moved into such a group is news.
   - **Safety:** the export names asset groups, without IDs. A renamed group or a failed export
     would match nothing, so if a site's selection suddenly matches no machines, or, unchanged
     since the last run, less than half of that run's, the radar keeps the previous stack and
     alerts the admins. A selection an admin narrowed shrinks the site as intended. Software
     missing from 3 runs in a row is removed (agents miss check-ins); its open findings close
     as "no longer installed".
   - **Key:** Rapid7 requires an organisation key or a platform administrator's user key, since
     every export covers the whole organisation. A separate key for the radar (not the r7ivm
     stack's), so it can be revoked on its own; a Docker secret (`rapid7_api_key`) mounted into
     worker-egress only.
2. **File imports**, each a named source of the site (e.g. "BGA software export",
   "OT appliances list"); a new upload replaces that source's rows only:
   - wizard: upload → bounded preview with encoding/delimiter sniffing (UTF-8, BOM, cp1252; `,` or
     `;`) → column mapping with presets → platform, exposure and owning team for the whole file if
     the file does not say → import job with a report
   - preset **Rapid7 software export** (`Program, Type, CPE, Instances`): `Program` is split into
     vendor, product and version (version = last token that parses as one; vendor = longest
     known-vendor prefix from the CPE dictionary, CVE vendor strings and learned rules; legal forms
     such as `, Inc.` and `Corporation` end a vendor), `Type` drives noise filters, `CPE` is kept
     as a hint, `Instances` is the number of installations
   - preset **Rapid7 SBOM CSV** (`Asset Count, Family, Product, Vendor, Version`) and a generic one
   - CycloneDX (JSON/XML) and SPDX 2.3 JSON in phase 2; PURLs taken as given
   - **Done 2026-10-27** for what Rapid7 does not see (appliances): lists from CSV files, read in
     the browser (the API takes JSON rows, never a file, so no file format is parsed on the
     server), with delimiter and encoding sniffing, columns found by English or German headers or
     chosen, platform and exposure for the whole file, a preview with the lines left out and why;
     each list is owned by one team or none, and importing under its name replaces it (entries it
     keeps keep findings and triage); 5,000 rows a list. The Rapid7 presets are not built: the
     Bulk Export covers what Rapid7 sees.
3. **Software added by hand** (team analysts and site owners), for everything Rapid7 does not see:
   NetScaler ADC, firewalls, ESXi, storage, SaaS, OT, or software planned for rollout.
   - vendor and product (autocompleted from the CPE dictionary, CVE vendor/product strings and the
     site's alias rules), a version or "any version" (matches all versions as *probable*),
     platform, exposure, optional CPE/PURL, notes; e.g. "Citrix NetScaler ADC 14.1, appliance,
     internet-facing", added by the network team
   - other ways in: quick-add from a lookup result or finding, bulk paste of
     `vendor;product;version` lines, the API for scripts
   - never touched by imports or the Rapid7 sync; every change in the audit log; a review date
     (default 6 months) reminds the team to confirm the entry
   - **Done 2026-10-27** (migration 0019): one entry or pasted lines (`vendor;product;version`, or
     columns copied from a spreadsheet), an empty version for any version, platform, exposure,
     installations, teams, note, review date (flagged on the Software page when due; no mail yet).
     Analysts for their teams' entries, the site's analysts and owners for all; the same software
     added twice is one entry with both teams. **Done 2026-10-29:** the product field suggests
     the names the vulnerability data uses (most CVEs first; a chosen name fills the vendor too),
     and quick-add ("Add to site") from a CVE's or a BSI advisory's lookup result and from a
     finding ("Add to another site"). Open: CPE/PURL.
- **Findings of software added by hand or with a list** are listed at once but are no news (no
  mail, no radar): whoever added it knows it is there. News about them later is news as usual
  (decided 2026-10-27).
- Each run of a source creates an `inventory_import`; the diff against the previous run (added,
  removed, upgraded) decides what gets re-matched. **Done 2026-11-08 for the Rapid7 import:** an
  upgrade (same product, platform and exposure, another version) keeps the entry, its findings and
  their triage; findings the new version is not affected by resolve as "updated to …".
- **Noise filters** per site, defaulting to: ignore Microsoft Store packages and browser add-ons
  (Rapid7 `Type`), drivers and language packs; ignored rows stay visible and can be switched back.
  **Done 2026-10-27** (migration 0020, `site.noise_filter`): kinds by Rapid7's type, and family
  where it narrows the type; defaults Store apps ("Application Management" / "Intune Store App":
  405 entries with 5 findings on BGK's sites) and browser add-ons. Rapid7 names no driver or
  language-pack type on BGK's sites, so those are left to the Mapping review's ignore rules. The
  site's owners change it on the Software page; switching a kind back on brings its findings
  back without news.

**Distro context for Linux packages.** Distro packages are matched only against their distro's
advisories, never against upstream versions (backports).
- From the Rapid7 export: the OS of the systems the package was seen on, kept as the entry's
  platform, e.g. "Ubuntu Linux 22.04" → Canonical's OVAL of `jammy`, "AlmaLinux 9.7" →
  AlmaLinux's OVAL of 9, "Oracle Linux 9.6" → Oracle's `ol9`. Exact. Checked on BGK's machines
  (2026-10-25): Rapid7 names the OS "Ubuntu"/"Linux"/"22.04", "Oracle"/"Linux"/"9.6",
  "AlmaLinux"/"Linux"/"9.7"; five Ubuntu machines have no release ("Ubuntu Linux": every
  release with data is tried, matches are probable); one machine has only a fingerprint
  ("LINUX 5.4"). Debian 13 → Debian's OVAL names source packages, so Debian needs its package
  index (binary → source) first; SUSE (one BGA host) later. Software added by hand: the
  platform chosen.
- In aggregate files, inferred per row, and marked as inferred:
  - prefix `Ubuntu` → Ubuntu; release from markers like `ubuntu0.22.04` or `~24.04`; without one,
    matched against every Ubuntu release the site has, as *probable*
  - prefix `Debian` → Debian; release from `+debNNu…`
  - prefix `Linux` + `.alma` → AlmaLinux; `.0.N.el9` or `uek` → Oracle Linux; plain `.el9` → "EL9,
    Alma or Oracle": checked against both, *confirmed* only if both agree
  - prefix `Linux` without an `el` tag → SUSE-style; needs the distro set on the import
  - otherwise status "distro needed" and no matching
- Version comparison uses the distro's rules (dpkg for Ubuntu/Debian, RPM EVR for EL and SUSE),
  ported from dpkg's and rpm's own code (`matching/versions.py`; univers is not needed). Rapid7
  keeps epochs (`1:8.9p1-3ubuntu0.10`, `1:2.52-4.el9`), so the comparison is exact.
- Rapid7 reports binary packages (`openssh-client`, `libssl3`, `kernel-uek-core`), its vendor is
  "Ubuntu"/"Debian" for deb packages and "Linux" for RPMs; Ubuntu's advisories name source
  packages, so a release's catalogue maps each binary to its source.

**Identity resolution** (`identity/`, done 2026-10-26), for everything that is not a distro
package, Windows or Linux itself:
- **Canonical names** (`identity/normalize.py`), the same for Rapid7's names and the CVE
  records':
  - vendor: case folded; ®/™, legal forms and generic words at the end dropped ("Check Point
    Software Technologies Ltd." → "check point", "Python Software Foundation" → "python");
    placeholders ("n/a", "Unknown") → no vendor
  - product: case folded; ®/™, bitness and architecture, language tags ("- Deutsch", "(x64
    de)"), build numbers in parentheses and the vendor's name at the start dropped, the vendor's
    name only if a word remains ("Python 2.7.12" stays)
  - base: the product without a version at its end ("python 2.7.12" → "python"), and that
    version as a hint
- **Product names** (`product_name`, `identity/index.py`): every product the CVE records name
  (lookup keys `vp` and `cpe`), under its canonical name; rebuilt after each change of the CVE
  list (about 110,000, seconds). A record without a vendor gets the one its product starts with,
  if other records name that vendor: Intel writes vendor "n/a" and "Intel(R) PROSet/Wireless
  WiFi software" (1,710 CVEs against 162 that name Intel).
- **Resolver order** (`identity/resolve.py`):
  1. the site's mapping rules (`mapping_rule`): for the name, then for every version of it
     (`any_version`); "map" to products, or "ignore". Rules stay in their site, because they
     show what it runs. A rule may name a product by its canonical name instead of its keys
     (`name:citrix:workspace environment management`): a product to watch for, which no CVE
     record names yet; at each matching it stands for whatever keys the records name so.
  2. the radar's alias list (`identity/seeds.py`), checked against the CVE list: Python's
     installer is CPython, compared by the version in its name (3.14.3150.0 is 3.14.3), also as
     "Python 3.11.0 Core Interpreter" (five of eleven installations on the BGA list have no other
     entry), and its other parts are excluded ("pip Bootstrap"); Office from Microsoft 365 is
     Microsoft 365 Apps (Microsoft's CPE `office_365` is Office for Mac); MSXML is XML Core
     Services; Edge is Chromium's (Microsoft's "Microsoft Edge (Chromium-based)", NVD's
     `edge_chromium`, CISA's "edge"): by the name alone it met only NVD's `edge`, EdgeHTML of
     2015 to 2021 (added 2026-10-27, identity version 3). Patterns cover names with a version
     inside.
  3. the products of the same canonical name, then of the base
  4. otherwise the review queue. Names without a vendor (browser extensions) are never
     identified by the name alone. Before the product names exist, the plain key is used.
  Of entries that are one product and version on one platform and exposure, one keeps the
  findings (Python's bundle and its Core Interpreter). The vendor's name stays in a product
  name where a version follows it ("Python 3.11.0 …"); a change of these rules raises
  `IDENTITY_VERSION`, and the next matching rebuilds the product names first.
  An explicit PURL or CPE from a CycloneDX/SPDX file or set by hand comes first once those
  imports exist.
- **Review queue** (`identity/review.py`, refreshed after each matching of a site; page
  **Mapping review**):
  - unmapped names, most installations first; mapped with a product search (every word in
    the vendor or product name), or ignored. Suggestions by name likeness (rapidfuzz) were
    tried and dropped (2026-10-26): on BGK's software most were wrong (MSXML → System.Security.
    Cryptography.Xml, Microsoft.AAD.BrokerPlugin → Microsoft.Data.SqlClient).
  - "Rapid7 finds, radar doesn't": CVEs InsightVM finds on the site's machines without a radar
    finding, where no software of the site maps to any product the CVE names; grouped by
    product. Distro CVEs and Windows itself are left out.
  - decisions are rules; analysts and owners of the site decide about every name, team analysts
    about their teams' names; a change queues the site's matching.
- **Evaluated** on the BGA software list (2026-10-22, 3,210 entries, 1,280 of them no distro
  packages) against the full CVE list, as a test site: the plain names identified 197 entries,
  the resolver 440; 502 names remained for the review (Deskcenter, Intel drivers, browser
  extensions), 396 after the alias list's patterns. On BGK's sites (2026-10-26): 8,112 and 2,119
  entries, 37,602 and 12,554 findings, matched in 15.5 and 5.3 s; 438 and 71 unmapped names. Findings: about 10,700 instead of 2,200, after fixing what the larger
  matching brought to light (section 4: Adobe's default status, years in versions, Office for
  Mac). Findings that only a new way of identifying brings (a new version of the resolver,
  a new rule) are baseline, not news.

### 4. Matching and version evaluation (`matching/`)
- **Inverted index** over `AffectedEntry` keys. Matching runs per site and is triggered by:
  - an ingest batch: changed vulnerabilities × the software of every site
  - a new inventory import or a mapping change: those components × the window (phase 2: the full
    corpus)
- A finding is (site, software, vulnerability): the same CVE is a separate finding with separate
  triage in each site, visible to the teams that own the software.
- **Version verdict** (`matching/verdicts.py`): `AFFECTED`, `NOT_AFFECTED` or `UNKNOWN`
  (unparseable range such as the Microsoft aka.ms URLs, missing versions, unknown scheme, an
  installed version less precise than the bound: a Windows build without its revision).
  `defaultStatus` is honoured; a version in no stated range is not affected unless the record's
  default status says so. Rules learned from the full CVE corpus (2026-10-25):
  - All rows of a key count together, and a definite verdict from a clean interval wins over
    `UNKNOWN` from rows that are not understood: the kernel CNA, for one, states git ranges and
    version ranges as separate items; NetScaler's FIPS editions are not understood while the
    plain releases are (Citrix Bleed).
  - Ranges per branch: several open intervals of one product ("0 < 14.1-73.41", "0 < 13.1-64.28",
    as NetScaler and others write them) apply to their own branch. The installed version is
    compared with the interval of its branch (the longest common prefix), else a fixed 13.1-70
    build would count as "below 14.1-73.41".
  - Versions are compared without a "v"/"V" prefix (Siemens writes "V3.1.0").
  - Rules from matching applications by name (2026-10-26):
    - A version after every listed interval is not affected, even where the record's default
      status says "affected": Adobe's records list "≤ 24.005.20307" with that default, which
      made every later Reader affected by every older CVE.
    - A year in front meets a two-digit version as such: Adobe wrote "2017.009.20058" for
      Reader 17.009.20058 (today 26.001.21563).
    - Ranges written as comparisons (">=4.0.0, <4.0.6", GitLab's records, about 10,000) and
      "before version 23.20.0" (Intel's) are read; an entry "unspecified" up to "None" next to
      the real one (Adobe's) says nothing.
    - A statement limited to other systems does not apply: CVE 5 `platforms`, a CPE's target
      software (`office_365` on `macos`), and Microsoft's Mac builds (16.96.25041326, where
      Windows has 16.0.19822.20180): Microsoft names Office for Mac's apps without "for Mac"
      at times ("Microsoft OneNote", CVE-2025-29822).
- **Windows itself** (checked on BGK's machines, 2026-10-25): Rapid7 records a Windows
  machine's OS with its feature update, never the build: "Windows Server 2025"/"24H2" (676
  machines), "Windows 11"/"25H2" (92) or "24H2" (1), "Windows Server 2022"/"21H2" (84),
  "Windows Server 2019 Standard Edition"/"1809" (2), "Windows" with no or another version
  (8); the OS version in the asset export has the same values (and "6.3" for Server 2012 R2).
  Microsoft's CVE records name builds per product ("Windows Server 2025": "10.0.26100.0" up to
  "10.0.26100.4349"; Windows 11 as "Windows 11 Version 25H2"). Compared as text, "24H2" sorted
  above every "10.0…" build, so the first release with the matching counted all of them as not
  affected. Implemented 2026-10-25 (`matching/windows.py`): the feature update maps to its build
  line (24H2 → 10.0.26100, 25H2 → 10.0.26200, Server 2022's 21H2 → 10.0.20348, 1809 →
  10.0.17763, 2012 R2's 6.3 → 6.3.9600) and the product to Microsoft's name (edition dropped).
  The line decides the release, not the installed monthly update: findings on it are
  *probable*, with the fixed build. **Decided 2026-10-25:** only CVEs published in the last 60
  days, or added to KEV within them, make findings; then they resolve ("Windows CVEs count for
  60 days"), and the installed updates are Rapid7's to check (its detections, section 5, show
  which machines lack them). A Windows without a known release ("Windows", no version) is not
  matched; a whole build (with the monthly update) is compared exactly, without the window.
- **Distro advisories** (implemented 2026-10-25, rules from matching the estate's 12,896 Linux
  package entries against the real feeds; the first run gave 268,517 findings, these rules
  brought them to 39,075 without losing a real one):
  - All advisories that name a CVE for one package count together, as alternative builds of the
    fix: the installed version is compared with the build of its own minor release (`el9_6`),
    else with the earliest. A later rebuild for 9.8 that lists the CVE again does not undo the
    fix of the installed 9.6 build.
  - A kernel counts once, by its image (Ubuntu's `linux-image-*`, the RPM distributions'
    `kernel-core`), not again by every package built from it (modules, tools, `python3-perf`):
    those brought 3,500 findings each. Of a site's installed versions of one kernel and stream
    only the newest is matched; older ones are mostly left over after updates (whether a
    machine still runs one is Rapid7's question), and their findings resolve with "a newer
    kernel is installed".
  - An Ubuntu kernel image is mapped to its kernel by version and flavour (`5.15.0-<abi>-generic`
    is `linux` on 22.04). `linux-riscv` shares both and has nearly every CVE unfixed: the
    distribution's own kernel is taken over kernels of particular hardware.
  - A CVE that the distribution rates low or negligible and has no fix for makes no finding,
    unless it is in KEV.
- **Confidence:**
  - **confirmed**: an exact key (distro package, PURL, CPE, alias, vendor and product) + AFFECTED
  - **probable**: an exact key + UNKNOWN, or AFFECTED for a machine whose release is not known
  - **possible**: not used: names alike make no finding
- Each finding stores its evidence (source, key, advisory, rating, compared versions) for the
  "why it matched" panel.
- **When:** after every normalisation that changed vulnerability data, after every Rapid7
  import, daily at 05:30 UTC as a safety net; one matching at a time, at most one waiting. Only
  changed findings are written: a run over the estate's Linux packages takes 4.4 s, a run with
  nothing new writes nothing. The first matching of a site's software is its baseline, and so
  are new findings that only feeds new since the site's last matching decided: a feed's first
  load (added by an update, or blocked by a firewall until then) brings records of years, not
  news. News of a feed the site already had is news.
- **Not yet:** an Ubuntu CVE shows once per installed binary of its source (`imagemagick`,
  `imagemagick-6-common`, …); the Findings page should group them by source and fix.
- **Microsoft:** a CPE match from CNA `cpeApplicability` stays "probable" until the MSRC connector
  (phase 3) resolves the fixed build.

### 5. Rapid7 coverage (`sources/rapid7_content`, `sources/metasploit`, `sources/rapid7_blog`, `inventory/detections`)

For every finding the radar answers what Rapid7 knows about the CVE. "No Rapid7 check yet" is where
the early warning matters most; once InsightVM detects the CVE, remediation is tracked there.

- **Coverage state** of a finding, shown as a badge and filterable:
  - `no check`: the InsightVM vulnerability content has no definition with this CVE
  - `check available`: since the earliest date Rapid7 added a definition naming the CVE (the lag
    after publication is shown), with the number of definitions and their platforms
  - `detected`: InsightVM found it on N machines of the team (site owners: of the site), first
    found on …
  - plus, independent of the state: Metasploit modules (name, rank, check method), ExploitDB
    entries from the InsightVM content, Rapid7 ETR or disclosure posts (links), and the link to
    the CVE's page in the Rapid7 DB
- **Effects:**
  - **Confidence:** a detection on the machines of the team that owns the software makes the finding
    `confirmed (Rapid7)`; the evidence names the Rapid7 vulnerability ID.
  - **Priority:** a Metasploit exploit or auxiliary module counts as a public exploit (P2), and so
    does a Rapid7 ETR post. Post modules do not: they need a session on the target first. The
    exploits of the InsightVM content (Metasploit, ExploitDB) count too, but only from a check
    that names the CVE alone (fixed 2026-10-27: InsightVM's lists of unaffected CVEs, such as
    `linuxrpm-rhsa-rhel9-family-unaffected-vulns` with 12,434 CVEs, carried the exploits of all
    their CVEs and made 9,266 findings P2; those lists are left out, they are no checks). The
    Metasploit metadata stays the main source for modules: it also covers CVEs without an
    InsightVM check (the early-warning case), names the type and the check method, and is
    updated sooner.
  - **Events:** RAPID7_CHECK_ADDED, RAPID7_DETECTED, NEW_EXPLOIT (also for Metasploit), RAPID7_ETR.
  - **Missed matches:** a CVE that Rapid7 detects on a site's machines without a radar finding points
    at a missing or wrong mapping. It goes to the review queue ("Rapid7 sees CVE-… on 14 machines of
    the Linux team; no radar finding") and never becomes a finding by itself: the radar does not
    duplicate Rapid7's findings.
  - **Accuracy:** after each import, the overlap of radar findings and Rapid7 detections (for CVEs
    with a Rapid7 check) per site is recorded and shown to admins; it replaces the manual
    cross-check in Verification.
- **Privacy:** detections are aggregated during the import exactly like the software: per site and
  team the CVE, the Rapid7 vulnerability ID, the number of machines and the first-found date. Asset
  IDs are used only in memory while the import runs, to count machines and assign them to sites and
  teams. No asset ID, host name or `proof` is stored, `proof` is never read, and the export files
  are deleted after the import.
- **Access:** the InsightVM content, Metasploit modules and Rapid7 posts are global vulnerability
  data. Detections are site data behind `site_access`, filtered by team like the software.
- **Status (2026-10-25):** implemented are the InsightVM content (feed `rapid7_content`), the
  detections from the import (aggregated in pyarrow: about 12 million rows a day reduced to distinct
  (vulnerability, machine) pairs, then counted per site, team and CVE; team rows carry their own
  checks and first-found time, so a team never sees another team's), the coverage state per finding
  (API, Findings page with column, filter and tiles, the finding's detail, Lookup), "confirmed by
  Rapid7" and P2 for exploits from the InsightVM content. Until the content has loaded once, a
  finding that is not detected shows `unknown` instead of `no check`. The catalog is read in slices
  by modification date, each checked against its count, since paging through all of it ends early
  (see the source table). Rapid7's DB pages are per CVE
  (`/db/vulnerabilities/<cve-id>/`; the pages of single checks redirect there). Missed matches are
  in the review queue ("Rapid7 finds, radar doesn't", section 3).
  *2026-10-26:* the Metasploit metadata (feed `metasploit`, hourly at :35; tables
  `metasploit_module`, `metasploit_module_cve`) and the ETR and disclosure posts (feed
  `rapid7_blog`, hourly at :15; tables `rapid7_post`, `rapid7_post_cve`) are implemented, with
  P2 for exploit and auxiliary modules and for ETR posts, and the modules (type, rank, check) and
  posts in the finding's detail and Lookup. First live load: 3,129 modules naming 3,537 CVE
  links, 11 posts (8 ETR, 3 disclosures); on the BGA test data 5 findings (3 CVEs) moved to P2.
  Open: the events (with the radar view) and the overlap per site.

### 6. Prioritization (`scoring/rules.py`; rules are editable per site and versioned)
- **P1 Critical Priority / Immediate Action** (German: Kritische Priorität / Sofortige Maßnahme):
  confirmed or probable match AND (KEV OR EUVD exploited OR SSVC exploitation =
  active).
- **P2 High Priority** (Hohe Priorität): a match AND (public exploit OR Rapid7 ETR post OR EPSS ≥ 0.10 OR SSVC
  exploitation = poc with automatable = yes OR CVSS ≥ 9.0).
  - "Public exploit" means a Metasploit exploit or auxiliary module, an Exploit-DB entry, or a
    Nuclei template (done 2026-10-27).
  - **Decided 2026-10-27: Exploit-Index is not used.** Its GitHub links' trust tiers do not tell
    exploits: the 12 *Verified* repositories (45,564 CVEs) are mostly data mirrors
    (`fkie-cad/nvd-json-data-feeds` 21,176 CVEs, `ARPSyndicate/cvemon` 17,819,
    `ARPSyndicate/cve-scores` 9,363), and *Unknown* links (86 %) are unvetted. Nuclei templates
    come straight from ProjectDiscovery's `cves.json` instead; Vulhub only in Exploit-Index's
    per-CVE files, so not yet.
  - **EUVD exploited** (done 2026-10-27): ENISA's list is all of CISA KEV plus 16 CVEs (checked
    2026-10-27); those count as exploited the same way.
- **P3 Medium Priority** (Mittlere Priorität): a match AND CVSS ≥ 7.0.
- **P4 Low Priority / Deferred Action** (Niedrige Priorität / Zurückgestellte Maßnahme): all
  other matches.
- *Names changed on 2026-10-26* by the user's decision, from "Act now / Act soon / Plan / Track".

**NVD in the matching (evaluated 2026-10-26 on the BGA data):** NVD's whole list in the
development database took 4.5 minutes to normalise and 0.7 GB; the BGA test site's findings
went from 11,025 to 138,177, about 122,000 of them Google Chrome (versions 138 to 146 on the
machines; 228 P1 by CISA's SSVC). Two corrections came out of it:

- **The fix named twice:** Google's CVE records state `"version": X, "lessThan": X`, an empty
  range by the schema's letter; 6,038 CVEs do it (4,315 Chrome, also Ivanti, Microsoft,
  JetBrains, Ubiquiti). The CVE list's normaliser now reads it as "below X". Without it the
  radar was blind to Chrome's CVEs, the ones NVD does not analyse included.
- **NVD statements without versions decide nothing:** NVD lists the products of old CVEs
  without versions (`*`, `-`), which matched today's Edge (EdgeHTML's CVEs of 2017),
  PowerPoint 365 (2007) and Media Player (2009): 3,461 findings of 256 CVEs, and about 1,000
  "probable" ones. NVD's statements count only with a fix, a last affected or an exact version,
  or where they rule the installed version out (820 findings, mostly Adobe Reader, resolve by
  NVD's ranges where Adobe's records left the version open).

**Improved normalisers:** each feed's normaliser has a version (`NORMALIZER_VERSIONS`); when an
update raises it, the worker normalises all of the feed's records again by itself, and the
findings that brings are baseline. The feed's generation is odd from the start of such a
normalisation until it is done (also when it stopped short: the next normalisation of the feed
does all records), and even after; a matching records a feed only with an even generation that
did not change while it read, and takes a feed of a generation it did not know yet for new,
like a feed's first load. A first load is normalised once its run has finished, not in parts.
- "Possible" matches are capped at P3 unless the CVE is in KEV.
- **Exposure modifier:** if the software is internet-facing (or in the DMZ, configurable) and the
  vulnerability is network-exploitable (CVSS `AV:N`), the finding moves up one level (P3 → P2,
  P2 → P1). Software without an exposure gets no modifier.
- Within a priority, findings sort by exposure, then number of installations, then EPSS, then
  CVSS.
- The UI shows which rule fired.

### 7. Events, radar window, notifications (`notify/`)
- **Events** (`finding_event`), extending VulnRadar's `state.py` `Change` types and stored in the DB:
  - NEW_FINDING
  - NEW_KEV
  - NEW_EXPLOIT
  - EPSS_SPIKE
  - SEVERITY_UP
  - NOW_AFFECTED
  - FIX_AVAILABLE
  - RAPID7_CHECK_ADDED, RAPID7_DETECTED, RAPID7_ETR (section 5)
  - REJECTED (closes the finding automatically)
- **The radar is driven by events, not by publication date.** It shows findings with events in the
  window (default 24 h; 48 h and 72 h selectable). An old CVE that enters KEV today is in the window.
- **Digest:** daily at 07:00 Europe/Berlin per team (its own software only) and per site for the
  site owners (everything, including unassigned software), covering everything since the last
  successful digest (so Monday includes the weekend). P1 findings are pushed immediately. A
  message never mentions another site or another team's software. Admins can add a cross-site
  route, e.g. every P1 of every site.
- **Channels:** SMTP relay, and a Teams Workflows webhook (Adaptive Card, adapted from
  `VulnRadar/vulnradar/notifications/teams.py`).
- **No alert flood:** the first import of a source marks historical findings as `baseline`.
- **Status (2026-10-26):** e-mail is implemented, opt-in by the users' decision: nobody gets mail
  without asking. Each user switches the digest and the P1 mails on for the sites they have a
  role in and their teams, to their own address (`mail_subscription`, account menu → E-mail
  notifications; a subscription counts only while its user may still see what it covers); a
  site's owners add shared mailboxes per site and team (`site.mailboxes`, `team.mailboxes`).
  Mails are in English or German (decided 2026-10-26, for colleagues less fluent in English):
  each user chooses for their own mail, the owners for each site's and team's mailboxes; the
  UI stays in English, and the CVEs' own texts stay as the data has them.
  The digest goes out on weekdays at 07:00 (decided 2026-10-26: weekdays, Monday's covers the
  weekend, at most a week back; no news, no mail): P1 and P2 listed by software entry (done
  2026-10-27: one Oracle advisory for Firefox brought 48 CVEs, 96 lines before), each with its CVEs
  and their reasons, the version to update to and the advisory naming it, and a link; P3 and P4
  counted, resolved findings counted. A P1 mail follows the matching
  that finds a new P1 (within a day; older ones are left to the digest). One message per
  recipient, through the SMTP relay from worker-egress (`notify/`); `mail_log` records each
  mail with its recipients and outcome (Sites → Mail). The events so far are the news the
  digest needs (`finding_event`): `new` (not baseline), `reopened`, and `raised` to P1 or P2
  by news about the vulnerability, i.e. its cause (KEV, SSVC, exploit, ETR post, EPSS, a score
  only while the CVE is at most 30 days old) rests on feeds the site's last matching had
  already: a feed's first load raises nothing. The radar view shows the same news live (done
  2026-10-27). **Done 2026-10-27** (migration 0018): `fix` (a record names a fix where none was
  named, from a feed the site's last matching had already; in the mails and on the radar) and
  `detected` (InsightVM finds the CVE now; on the radar only, never a mail: the radar named the
  finding before). A report names them only where nothing else happened to the finding in its
  window: a fix does not hide that a finding is new. The binary packages of one Ubuntu source
  package are one entry in the radar and the mails, each CVE once (done 2026-10-27: Ubuntu's
  update of 2026-10-27 named 74 MySQL CVEs on each of MariaDB's packages, 1,110 events); the
  findings and their triage stay per package. Findings without a fix from the distribution
  stay news (decided 2026-10-27: an open state must not go unnoticed; Canonical's OVAL does not
  tell "not triaged" from "confirmed" or "deferred"): a Findings filter *fix available / no fix
  yet*, a radar tile *no fix yet*, and *fix available* news once the fix ships. Open: the Teams
  channel.

## Data model (PostgreSQL)
- **Ingestion:** `source_state`, `ingest_run`, `ingest_error`, `raw_record` (source, source_id,
  modified, sha256, payload JSONB)
- **Vulnerabilities:** `vulnerability` (with the shown CVSS metric and SSVC), `vuln_metric` (per
  provider and CVSS version), `vuln_affected` (key, intervals, quality, origin, feed), `kev_entry`,
  `epss_score` (current and previous score), all implemented; later `vuln_alias` and
  `exploit_signal` (cve, source, url, trust_tier, safety_score, first_seen; for Metasploit also
  module name, type, rank and check method)
- **Rapid7 coverage** (implemented, except `rapid7_post`): `rapid7_vulnerability` (Rapid7
  vulnerability ID, title, added, modified, published, severity, CVSS, categories, exploits: the
  InsightVM content), `rapid7_vulnerability_cve` (CVE, Rapid7 vulnerability ID), `rapid7_post`
  (guid, title, link, published, categories, CVEs), `rapid7_detection` (site, CVE, Rapid7
  vulnerability IDs, machines, first found, imported at) and `rapid7_detection_team` (site, CVE,
  team, Rapid7 vulnerability IDs, machines, first found). No table holds machines.
- **Sites and teams:** `site`, `site_member`, `team` (site, slug, name), `team_member` (team, user,
  source manual/oidc, role viewer/analyst), all implemented; `site_rapid7_group` (site, asset
  group name; admins), `team_rapid7_group` (team, asset group name), `exposure_group` (asset
  group name → exposure; admins), `rapid7_group_set` (a combination of asset groups with its
  machines and machines with a software list, from the last export: enough for pickers,
  previews and overlaps without keeping any machine), `rapid7_run` (each run of the import);
  all implemented
- **Inventory:** `inventory_source` (site, kind rapid7/file/manual, name), `inventory_import`
  (source, file hash, counts, report; for Rapid7 also the coverage: machines, machines with a
  software list, machines per asset group, from which owners pick team groups), `software` (site, origin, raw program/vendor/product/version/
  type/CPE hint, platform and whether it was inferred, exposure, tags, any_version flag, number of
  installations, review_by, resolved keys, status, confidence, ignored), `software_team`
  (software, team, installations on the team's machines; for manual and file entries the team
  that added them), `mapping_rule` (site, or
  global for seeded rules), `cpe_dictionary`. No table holds systems.
- **Findings:** `finding` (site, software or none once it is gone, vuln, the software's name and
  version as matched, verdict, confidence, priority and the rule that set it, evidence JSONB,
  status incl. `resolved` with its reason, baseline, first seen, resolved at; implemented),
  `site_match` (each site's last matching; implemented), later assignee, justification, due,
  `finding_event`, `priority_ruleset` (site)
- **Distro data** (implemented): `distro_package` (release, installed package → source, Ubuntu),
  `distro_kernel` (release, kernel → version and flavours), `kernel_affected` (release, kernel,
  CVE, fixed ABI or none; narrow, about a million rows per Ubuntu release); distro advisories
  are `vuln_affected` rows of key type `distro` with advisory and rating
- **Notifications:** `notification_route` (site and team or "site owners"; or all sites, for
  admins), `notification_log`
- **Access:** `app_user`, `session`, `api_token` (hashed), `audit_log` (append-only)

## API and UI
**REST under `/api`.** The OpenAPI schema is generated from the code; `/docs` is visible to admins
only. Endpoints:
- session and auth
- sites and members (phase 0); per site its Rapid7 asset groups with the preview, exposure
  groups, the Rapid7 import status (admins)
- everything of a site under `/api/sites/{slug}/…`, behind the one site dependency, which also
  limits every list and object to the caller's teams: teams with their asset groups and members, inventory
  sources and imports, software (including manual entries), mapping rules, radar, findings
  (filter, bulk triage), priority rules, notification routes, the site's audit trail
- vulnerability lookup by any ID; "does it affect us?" is answered for the caller's sites only
- sources (health, manual run)
- exports: CSV with formula-injection escaping, JSON, CycloneDX VEX (CSV done 2026-10-27:
  `GET /api/sites/{slug}/findings/export.csv` with the list's filters, for Excel in German)
- audit log

**Pages:**
A site switcher in the header chooses the site for all pages below; members of one site never
see another, admins also get "All sites". Every page shows only the software of the caller's teams
(all of it for site owners, site-wide roles and admins).

1. **Radar** (home): window selector, new and changed findings by priority, tiles (P1/P2, KEV hits,
   new exploits, internet-facing software, findings without a Rapid7 check), counts per team,
   source-health strip. **Done 2026-10-27** (`GET /api/sites/{slug}/radar`): 24, 48, 72 hours or 7
   days; the news by software entry as in the digest (`notify/report.py`, `by_software`), what
   triage settled left out; tiles by priority, in KEV, without a Rapid7 check yet, resolved; a
   team filter; a CVE opens its panel for triage; links to the findings with **News since**.
   **Done 2026-10-27** as well: tiles for news with a public exploit (Metasploit, Exploit-DB,
   Nuclei), a fix available, a detection by Rapid7; the news per team by priority (site-wide
   roles and members of several teams; a team's name narrows the radar); a tile for news on
   internet-facing or DMZ software (done 2026-10-27).
2. **Findings**: virtualized table with filters (team, platform, exposure, priority, status, KEV,
   EPSS, CVSS, confidence, vendor, Rapid7 coverage). Bulk triage: new → acknowledged → in progress → mitigated / not affected /
   risk accepted (with justification). **Triage done 2026-10-27** (`triage.py`, migration 0016):
   analysts for their teams' software, the site's analysts and owners for all of it; a reason for
   not affected and risk accepted; only the site's owners accept a risk, until a review date at
   most six months ahead, after which the finding is open again and in the next digest; news
   that raises a finding with an accepted risk to P1 or P2 ends the acceptance (decided
   2026-10-27). One finding in its panel, several by check boxes, all open ones of a software
   entry from **By software**; each change audited. "Open" is new, acknowledged, in progress;
   "settled" is mitigated, not affected, risk accepted. A matching writes only what it decides
   of a finding (its facts; its status only when it resolves or reopens it), so triage made
   while it runs stays. **By software** (done 2026-10-27): the same findings per
   software entry, with their counts by priority and the version that fixes them, since an
   outdated browser has thousands (BGA: about 122,000 of 138,000 are Chrome's).
3. **Finding detail**:
   - description as plain text, scores per source, exploit signals (PoC links grouped by source
     and trust tier)
   - "why matched" evidence, the software entry with platform, exposure and installations
   - **Rapid7**: check available since …, detected on N machines of the team since …, Metasploit
     modules, ETR and disclosure posts, link to the Rapid7 DB
   - linked BSI and EUVD advisories, event timeline, triage history
4. **Software**: the team's (or site's) software stack by platform and exposure; inventory
   sources, upload wizard, imports with diff and report; "Add software" form and bulk paste for
   appliances and the like; noise filters; for site owners, the unassigned software. **Done
   2026-10-27**: filters by team, platform, exposure, kind and source; the lists from files with
   their last import; "Add software" with bulk paste; "Import a list"; the noise filter.
5. **Mapping review**: unresolved and low-confidence components with candidates.
6. **Lookup**: any CVE/EUVD/GHSA/WID ID → merged record and "does it affect my software?", plus
   quick-add of the product; for admins, which sites and teams run it.
7. **Site settings** (owners): members; teams with their Rapid7 asset groups (chosen among the
   groups that occur on the site's machines) and members; priority rules, notification routes,
   noise filters, the site's audit trail; the site's own Rapid7 selection and import coverage,
   read-only.
8. **Admin**:
   - sites with their Rapid7 asset groups (preview before the first import), members, exposure
     groups, Rapid7 import status
   - sources, users, the whole audit log
   - source attribution page (includes the NVD notice its terms require; until then the Sources page
     shows it beneath NVD: "This product uses data from the NVD API but is not endorsed or certified
     by the NVD.")

## Security architecture
**Browser**
- **Headers** set by nginx:
  - CSP `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src
    'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`
  - Trusted Types: report-only first, then enforced
  - HSTS, on a dedicated hostname
  - `nosniff`, `Referrer-Policy: no-referrer`, COOP and CORP `same-origin`, Permissions-Policy
  - `index.html` is sent with `no-store`; hashed assets are cached as immutable
- **Vulnerability text is untrusted input.** It is rendered as plain text, and ESLint bans
  `dangerouslySetInnerHTML`. External links must be http(s) and get `rel="noopener noreferrer"`.
- **PoC links are dangerous content.** The app never fetches, clones or runs PoC code.
  - *Malicious* and *Suspicious* links are hidden behind a warning and shown as plain text, not as
    links.
  - *Unknown*-tier links carry a "do not run outside an isolated lab" note.
- **Session:**
  - cookie: `__Host-` prefix, HttpOnly, Secure, SameSite=Strict
  - stored server-side; idle timeout 30 min, absolute 10 h; rotated at login
  - CSRF: a token header on every state-changing request, plus `Origin` and `Sec-Fetch-Site`
    checks

**Backend**
- **OIDC** with state, nonce and PKCE. Roles come from IdP groups (`admin`, `site:<slug>:<role>`,
  `team:<site>:<team>:<role>`) or are granted by hand: viewer, analyst and owner per site,
  viewer and analyst per team, plus admin.
- **Site separation** is enforced in one FastAPI dependency (`site_access`): non-members get 404,
  as for a site that does not exist; admins are owners of every site. The same dependency hands
  each route the caller's teams; software and findings outside them answer 404 too, and lists
  are filtered in the query, not in the UI. A test walks every route under `/api/sites/{slug}`
  and fails if one does not use it; every site-data endpoint is tested with a member of another
  site and a member of another team (404) and with an admin (sees it). Background jobs, digests
  and exports take the site from the job, never from the data. Because admins see everything,
  the admin group stays small.
- **Uploads:**
  - 25 MB cap in both nginx and the app
  - limits on rows, columns and field size
  - XML through defusedxml; schema validation
  - the file hash is stored
  - parsing runs only in the worker without egress
- **Rapid7 export data:** the files hold every machine of the organisation. Only worker-egress has
  the key and downloads them; the worker without egress reads only the columns it needs (never
  host names, IPs or MACs, and from the findings never `proof`, which can hold paths, user names
  and banners) and deletes the files after the import, also after a failed one.
- **Inputs and queries:** Pydantic validation everywhere; ORM queries only; allowlisted sort and
  filter fields; generic error bodies; nginx `limit_req` on auth and upload endpoints.
- **Audit log:** logins, uploads, rule changes, triage, settings; shipped to Splunk.

**Infrastructure**
- **Containers** hardened as in r7ivm: non-root, read-only rootfs plus tmpfs, `cap_drop: ALL`,
  `no-new-privileges`, CPU/memory/PID limits, images pinned by digest, health checks. A one-shot
  `migrate` service runs before api and workers start.
- **Networks:**
  - the published TLS port only from the NetScaler's SNIP and the host itself (`DOCKER-USER`
    rules; ufw does not see ports published by Docker)
  - `edge`: proxy ↔ api
  - `internal: true`: api and workers ↔ db
  - api egress only to the IdP
  - worker-egress: DNS and direct HTTPS to public addresses (`DOCKER-USER` rules; private ranges
    closed, single internal targets such as the SMTP relay opened explicitly), host allowlist per
    connector
- **Secrets** as Docker secrets (`*_FILE`): DB passwords, session key, OIDC secret, NVD key, GitHub
  token, Rapid7 API key (only in worker-egress), webhook URLs.
- **Database roles:** a migration owner, and an app role limited to reading and writing rows.
- **Backups:** nightly encrypted `pg_dump` from a systemd timer; restores are tested (rehearsed
  2026-10-29 on a throwaway stack: `backup.sh`, then the restore into the same database and into
  a fresh volume, both identical to the state before the backup; DEPLOYMENT.md, step 10).
- **Database performance, without a cache server.** PostgreSQL's own buffers and the OS page cache
  are the cache; no separate cache (Redis, Valkey, memcached) and no pooler (PgBouncer) are
  planned:
  - The load is small: dozens of users; API queries are per site, use indexes and return pages
    of 100. The heavy work (imports, matching) runs as batch jobs in the workers, where a cache
    does not help.
  - The hot data (software, findings, the affected entries of products in use, summaries) is a
    few hundred MB to a few GB and fits in memory. Most of the 15–20 GB (raw payloads, history)
    is read only when normalization runs again.
  - A second store would hold copies of site data outside the `site_access` checks: every cache
    key would have to carry site and teams, and one mistake leaks data across sites. It would also
    be one more service to harden, patch and back up.
  - PgBouncer's transaction pooling breaks Procrastinate's LISTEN/NOTIFY, and the connections stay
    below the limit anyway (api and workers: pools of 10 plus 10 overflow).
  - **Instead** (phase 1, with the CVE corpus):
    - Tuning for the 4 GB container; today PostgreSQL runs with its defaults (`shared_buffers`
      128 MB): `shared_buffers=1GB`, `effective_cache_size=3GB`, `work_mem=16MB`,
      `maintenance_work_mem=256MB`, `max_connections=100` (explicit), `random_page_cost=1.1` if
      the VM storage is SSD, `default_toast_compression=lz4` (raw payloads), in a mounted
      configuration file.
    - `pg_stat_statements` and `track_io_timing`: slow-query statistics on the admin page and in
      the metrics.
    - Indexes for the matching keys and the filters, summary tables for the radar tiles
      (refreshed after each matching run), keyset pagination for long lists, pool sizes per
      service in `.env`.
    - Bulk writes with `COPY` (implemented for the normalisation): executemany sends a statement
      per row, and SQLAlchemy's multi-row INSERTs compile every value. Measured on the first load
      of the CVE list (414,000 records, 1.8 million rows): 12 minutes with the ORM, 3.6 minutes
      with `COPY`, now mostly the parsing itself.
  - **Revisit** when, with real data and after the tuning, the radar or findings API answers
    slower than 500 ms (p95), the database CPU stays above 70 %, connections exceed 80 % of the
    limit, or a second api instance is needed. Then, in this order: materialized views,
    PgBouncer in session mode for the api only, and a cache only for global data that belongs to
    no site (vulnerability lookups).

**Supply chain and CI**
- **Pinning:** hash-pinned `uv.lock`; pnpm with frozen lockfile and `minimumReleaseAge`; Renovate
  with a release-age delay.
- **Scanners:** pip-audit/osv-scanner, Trivy, gitleaks, Semgrep.
- **Dogfooding:** the build produces the app's own CycloneDX SBOM, which is imported into the app
  itself.
- **CI** (defined in `.gitlab-ci.yml` for git.test.bg-kliniken.de): formatting, lint, types,
  OpenAPI drift, tests against PostgreSQL, UI build, osv-scanner, gitleaks, Trivy configuration
  scan. It does not run yet: the project has no GitLab runner. Until then, `make check`,
  `make smoke` (the release archive, the images and the whole stack on the dev machine) and
  `make audit` run before every `make-release.sh`, and `make security-check` (ZAP, browser,
  TLS) when a release changes the API, the UI's headers or nginx.
- **Release pipeline** (phase 2), on a version tag:
  1. all CI jobs pass
  2. the backend and UI images are built from the pinned base images (BuildKit or rootless
     buildah)
  3. Trivy scans the images (fails on fixable HIGH/CRITICAL); a CycloneDX SBOM per image (also
     imported into the radar itself)
  4. smoke test of the stack with exactly these images: migrations up and down, all services
     healthy, `GET /api/session` answers 401, security headers present (today `make smoke` does
     this on the dev machine, from the release archive: `scripts/smoke-stack.sh`)
  5. the images are signed (cosign, key in a protected CI variable) and published by digest in
     the GitLab container registry, with the SBOMs and release notes; the `make-release.sh`
     archive stays as a fallback
- **Deployment stays a pull by an admin on the host.** `install-update.sh` gets an image mode: it
  verifies the signatures with the public key on the host, pulls the images by digest (or loads
  an image archive copied through the jump host, if the host cannot reach the registry), then
  backup, switch and start as now. The host no longer builds: it needs no access to Docker Hub,
  ghcr.io, PyPI or npm, runs exactly the images that were tested and scanned, and a rollback is
  the previous digest, without a rebuild.
- **No push deployment from the pipeline.** It would need a root-equivalent credential (SSH plus
  the docker group) for the host that holds the Rapid7 organisation key and the data of every
  site, stored in GitLab and reaching through the jump host: a compromised runner, pipeline or
  merge would lead straight into production. Updates are rare enough (weekly at most) for one
  command by an admin.
- **Waits for a GitLab runner.** None exists yet (as of 2026-10-25); the admin team may provide a
  separate machine for one later. Until then, releases are archives from `make-release.sh`, which
  `install-update.sh` builds on the host. Once the runner exists, still to clarify: the GitLab
  container registry, and whether dcvmcp01 can reach it (otherwise image archives through the
  jump host).

## Reuse from VulnRadar (MIT; keep the notice in `THIRD_PARTY_NOTICES.md`)
- **`VulnRadar/vulnradar/downloaders.py`:**
  - Port to async httpx with conditional GET: `download_cisa_kev`, `download_epss` (comment-line
    handling), `download_patchthis`, `_find_midnight_zip_in_assets` + `get_latest_cvelist_zip_url`
    (already handles today's `.zip.zip` asset name).
  - Reuse the inner parsing of `download_nvd_feeds` (`get_primary_cvss`, CWE extraction) for NVD API
    2.0 responses, which use the same schema.
- **`VulnRadar/vulnradar/parsers.py`:**
  - `pick_best_description`, `norm`, `cve_year_and_num`
  - `extract_cvss`, extended with CVSS 4.0 preference, ADP metrics and SSVC
  - `affected_vendor_products`, extended to keep `packageName`, `collectionURL`, `cpes`,
    `defaultStatus` and `changes`
- **Other modules:** the `Change` types in `VulnRadar/vulnradar/state.py` become the event model;
  the Adaptive Card builder in `VulnRadar/vulnradar/notifications/teams.py` is reused.
- **Not reused:**
  - `matches_watchlist` (two-way substring, empty-vendor bug)
  - `extractall`-based ZIP handling
  - JSON-file state

## Project layout (`bgk_vuln_radar/`, new git repo)
```
bgk_vuln_radar/
├── README.md  DEPLOYMENT.md  THIRD_PARTY_NOTICES.md  docs/PLAN.md (this plan)
├── docker-compose.yml  .env.example  .gitignore (.env, secrets/, certs/)
├── nginx/radar.conf.template          systemd/ (backup timer)
├── backend/  pyproject.toml  uv.lock  Dockerfile  alembic/
│   ├── src/bgk_vuln_radar/
│   │   ├── api/  core/ (settings, db, security, logging)  models/  schemas/
│   │   ├── sources/  base cvelist nvd kev epss osv euvd csaf exploits cpe_dictionary msrc
│   │   ├── sources/  … oracle_oval rapid7_content metasploit rapid7_blog
│   │   ├── inventory/ (rapid7 connector, aggregation, teams, scopes, detections)
│   │   ├── normalize/  sbom/ (csv_import, presets, cyclonedx, spdx)  identity/ (normalize, resolve, distro, rules)
│   │   ├── matching/ (index, versions, engine)  scoring/  notify/ (email, teams, digest)
│   │   ├── worker/ (procrastinate app, periodic tasks)
│   │   └── cli.py (bootstrap, ingest, rematch, create-admin)
│   └── tests/  unit/  property/  integration/  fixtures/ (trimmed recorded feed samples)
└── frontend/  package.json  pnpm-lock.yaml  vite.config.ts  Dockerfile (build → nginx image)
    └── src/  api/ (generated)  routes/  components/
```

## Delivery phases
| Phase | Deliverables |
|---|---|
| 0 Foundation (done) | Repo skeleton; CI definition (lint, types, tests, scans; runs once a GitLab runner exists); compose stack with hardened nginx/CSP; DB + migrations; local accounts with setup links, optional OIDC; **sites with strict separation** and site roles; audit log; worker framework with source health; KEV connector |
| 1 MVP radar | **Access:** **teams** with members and roles, also from IdP groups (done); team scopes by Rapid7 asset group (done); unassigned software for site owners (done). **Sources:** CVE List V5 (+ADP) with normalisation into vulnerabilities, metrics and affected products (done), KEV and EPSS normalised (done), the distributions' advisories: **Ubuntu, Oracle Linux and AlmaLinux OVAL** (done), NVD (done: scores, CPE configurations, status), EUVD (done), Nuclei templates and Exploit-DB (done; **Exploit-Index** dropped: the direct feeds and Rapid7's content replaced it); Debian dropped (decision 3). **Rapid7 coverage:** InsightVM vulnerability content and detections from the bulk export (done), Metasploit module metadata (done), Rapid7 ETR posts (section 5; done). **Database:** PostgreSQL tuning, `pg_stat_statements` (done). **Inventory:** **Rapid7 Bulk Export through pyR7ivm** (done: sites select Rapid7 asset groups and start empty; aggregated to software per platform and exposure; exposure from asset groups; no systems stored; Software page), file imports (generic CSV: done 2026-10-27; the Rapid7 presets are not needed beside the Bulk Export), **software added by hand** (appliances; done 2026-10-27, suggestions and quick-add 2026-10-29), noise filters (done), distro context, normalizer, alias rules, review queue (done: identity resolution with canonical names, product names from the CVE list, alias list, site rules, Mapping review page). **Matching:** version verdicts per distro, P1–P4 with exposure modifier (done: distro packages, Windows itself by its build line with CVEs of the last 60 days, other Microsoft software without fixed builds likewise, other software by identity resolution). **Pages:** Radar, Findings with detail and triage (done), export of findings (CSV; done), Software (done), Mapping (done), Lookup (done, with "does it affect us"; BSI advisories by ID), Site settings (done). **Notifications:** daily digest per team and per site by email (done: opt-in per user, shared mailboxes, weekdays at 07:00, P1 mails; sending through the relay works since 2026-11-23) and Teams cards (done; parked by management 2026-11-23, the channel's workflow stays off). |
| 2 Depth | BSI WID (done 2026-10-27: advisories, statements, fixes; lookup by WID ID 2026-10-29) and the CSAF providers of the BSI aggregator (open); direct exploit feeds (done: Metasploit, Nuclei, Exploit-DB; they replaced Exploit-Index); CycloneDX/SPDX (open); matching of new software against the whole corpus (done); triage workflow (done) + VEX export (open; CSV export done); rules editor (open; noise filters done); API tokens for scripted uploads (open; the Rapid7 import needs none); **release pipeline** with signed images and SBOMs, and the image mode of `install-update.sh` (open; needs a GitLab runner) |
| 1b News board | What the IT security press and BSI write about, hourly, with the links and whether it concerns us (`cve-news-board.md`): stage 1 done 2026-11-23, in production since 2026-11-26 with the corrections of that day (DEPLOYMENT.md, step 30) (feeds, article fetching for the IDs, the board with the three-site rule and BSI notices, inventory badges); stage 2 done 2026-11-26 (stories without a CVE that two sites tell, read from the headlines; headlines without an ID join the CVE they are about; the inventory by the story's name); stage 3 done 2026-11-26 (a mail per hour with what is announced for the first time, on weekdays by day, opt-in per user, shared mailboxes kept by the admins; a story only where the reader's software carries its name). |
| 3 Integrations | MSRC build-level verdicts (done: fixed builds and the exploit status from the Security Update Guide, sections 25 and 26 of DEPLOYMENT.md); ticket export (open); optional on-prem Ollama suggestions for unmapped components (open) |

## Verification
- **Unit and property tests** (`uv run pytest`, `pnpm test`):
  - version converters and verdicts on real cases: Patchstack `lessThanOrEqual` + `changes`;
    Microsoft aka.ms → UNKNOWN; OSV ECOSYSTEM ranges for Ubuntu (dpkg) and AlmaLinux (RPM); Oracle
    OVAL criteria for `.0.1.el9` and UEK packages; NVD `versionEndExcluding`
  - normalizer and `Program` splitting cases taken from `bga_all_sbom.csv` and
    `assets-software-20261022-1316.csv`; distro inference on its `Ubuntu`/`Debian`/`Linux` rows;
    `python3-*` rows with `cpe:/a:python:python:3.0` never match CPython CVEs
  - hypothesis fuzzing of CSV/XML input: must never crash or exceed limits
- **Ingestion:**
  - tests against recorded fixtures (respx)
  - a live smoke run `bgk-vuln-radar ingest --all --since 24h` must show non-zero counts for every
    source (about 500 new CVEs per day as of today)
  - Exploit-Index fixture: a new *Verified* PoC for an old CVE that is already a finding produces a
    NEW_EXPLOIT event and re-scores the finding to P2. A *Malicious* link is never rendered as a
    clickable link.
- **End-to-end:**
  1. `docker compose up -d --build`; all services report healthy.
  2. Run the bootstrap.
  3. Create the sites `bgk` and `bga`: both start empty. Select their Rapid7 asset groups, check
     the preview, create teams (Linux, Windows clients, network) with their asset groups, and run
     the import. Software lands in its site with platform, exposure and installations per team;
     Ubuntu, AlmaLinux and Oracle Linux packages get their exact distro; each OS is an entry; no
     host name, IP or Rapid7 asset ID is stored anywhere (checked with a database dump). A
     renamed group in a test export leaves the site's stack in place and alerts the admins.
     Import `assets-software-20261022-1316.csv` with the Rapid7 software preset: 25,220 rows,
     the Store packages and add-ons filtered, plain `.el9` packages marked "Alma or Oracle".
  4. The radar shows findings; spot-check 20 of them against cve.org and BSI.
  5. Inject a fixture KEV addition; a P1 push arrives in a test Teams channel and mailbox.
  6. As a member of the network team, add "Citrix NetScaler ADC, any version, appliance,
     internet-facing". Its KEV CVEs appear as P1 *probable* findings for the network team, and a
     new import or Rapid7 sync leaves the entry in place.
  7. A member of `bga` gets 404 for every `bgk` URL, and the `bga` digest mentions nothing of
     `bgk`; an admin sees both sites and every team. The Linux team of `bgk` sees no Windows or NetScaler
     findings, and gets 404 for their URLs; the site owner sees all of them.
- **Matcher accuracy** (second spot-check 2026-11-08: 63 of 64 right; the miss, a record's default
  "affected" applied past the fix of the version's own line, is a rule now): a labelled sample of about 100 component/CVE pairs from the BGA inventory,
  with ≥ 90 % precision for "confirmed". The overlap with the Rapid7 detections (section 5) is
  measured after every import.
  - Done for the distro advisories on 2026-10-25: the real Ubuntu (22.04, 24.04), Oracle Linux 9
    and AlmaLinux 9 files against the 12,896 Linux package entries of the estate's software
    export, in a test stack built like production. 31,168 findings, among them 39 in KEV, for
    example CVE-2025-41244 in `open-vm-tools` on the Oracle machines (fixed in
    `12.5.0-1.0.1.el9_6.2`) and CVE-2025-6558 in `webkit2gtk3-jsc`. Spot checks: every openssh
    version at or above Ubuntu's and Oracle's fix for CVE-2024-6387 has no finding, the ones
    below have one; only the newest image of each kernel has findings, as many as Ubuntu's
    unfixed kernel CVEs rated above "low" (2,273 for `linux` 5.15.0-198, 3,516 for
    `linux-hwe-6.8` 6.8.0-147); module packages have none. Cross-check with Rapid7 after the
    deployment (2026-10-25): InsightVM's proof for CVE-2025-41244 on the Oracle Linux 9.6
    machines names the same installed version, `open-vm-tools` 12.5.0-1.0.1.el9.
  - Labelled sample done on 2026-10-27: 64 open findings, stratified by feeds, confidence and
    urgency, checked against the CVE records and NVD. All 48 "confirmed" were right. Of the 16
    "probable", 14 are open by design (Windows without the monthly update, Ubuntu without a fix)
    and 2 were wrong: Apache's "9.0.0.M1 to 9.0.17" was not read as a range (Tomcat 9.0.112), and
    Cisco fixed a Webex CVE in its service. Firefox's findings were right, but named ESR 153.3 as
    the fix for Firefox 151, from NVD: Mozilla's records list only the fixes, which the radar had
    read as "not affected", so new Mozilla CVEs made findings only once NVD analysed them. All
    three fixed the same day (`DEPLOYMENT.md`, section 26), as was what InsightVM answers for
    Windows: none of 354 probable Windows findings was on a machine, though InsightVM checked
    each of their CVEs.
- **Rapid7 coverage:**
  - the probe with the radar's key ran on 2026-10-25 (v4 vulnerability search and
    `asset_vulnerability`); its results are in the source table
  - recorded fixtures for each source; a test that `proof`, asset IDs and host columns are never
    read; detections of one site or team never appear for another (404)
  - done for the InsightVM content and the detections on 2026-10-25: tests for the feed (fake
    pyR7ivm client shaped like the probe's records), the import (the columns read are checked,
    and no table holds a host name, asset ID or proof), the effects on findings and what each role
    sees. In a test stack built like production with 563,356 checks and 31,168 findings: the
    findings list answers in 108 ms, with a Rapid7 filter in at most 188 ms, the summary in 170 ms,
    the matching takes 5.3 s; the Findings page, a finding and the Lookup page show the coverage
    without CSP violations
  - live on dcvmcp01 (2026-10-25): the content feed's first run against the real API succeeded;
    Lookup for CVE-2021-44228 shows Rapid7's Nexpose/InsightVM checks and its Metasploit modules,
    and the link to Rapid7's CVE page works. The detections follow with the next import. That run
    had stored only part of the catalog (see the source table); with slices, read page by page,
    Lookup lists all 20 definitions Rapid7 has for CVE-2021-44228.
  - a Rapid7 ETR fixture raises a matched finding to P2; a change in the Metasploit metadata
    produces NEW_EXPLOIT; a detection without a radar finding lands in the review queue
- **Database:** with production-size data, the radar and findings queries use indexes (EXPLAIN)
  and answer within 500 ms at p95 (`pg_stat_statements`); the settings are checked with `SHOW`.
  **Looked at 2026-11-08** (5.95 GB, 77,000 open findings in the largest site): the list queries
  were fine; the Findings page's summary took 1.3 s mean / 579 ms warm, four correlated `EXISTS`
  per finding (KEV, detections, checks). Fixed by storing the three facts on the finding, written
  by the matching (migration 0024). Left as it is: the product-name rebuild after normalisations
  (454 runs × 7 s in two weeks, background).
- **Release** (phase 2): `install-update.sh` refuses an unsigned or altered image; the smoke test
  runs for every tag.
- **Security:**
  - header check with `curl -sI`; ZAP baseline scan; Playwright runs with zero CSP violations
  - negative tests must be rejected: no CSRF token → 403; viewer on an admin endpoint → 403;
    another site's or another team's data → 404; oversized or malformed CSV; XML entity bomb
    (OVAL included)
  - Trivy, pip-audit and osv-scanner report clean

  **Done 2026-10-29 against the throwaway stack of `make smoke --keep` (release build, self-signed
  certificate, a signed-in admin):** ZAP 2.x baseline scan (passive, spider and AJAX spider, 60 URLs):
  0 failures, 62 rules passed; the warnings were by design (HSTS off as configured for dcvmcp01,
  the report-only Trusted Types policy, `no-store` on the API, client addresses in the audit log).
  ZAP API scan (active, from `backend/openapi.json`, 67 endpoints with the session): 0 failures,
  117 rules passed; the findings were nginx's own 404 under `/api/health/` without the security
  headers, and (second run, with software in the site) a 500 for a NUL byte in a search text,
  which PostgreSQL refuses; both fixed (the template; `NoNulMiddleware` and `RequestModel`). Playwright over 16 UI pages signed in and the login page signed
  out: zero CSP violations, zero page errors. `sslscan`: TLS 1.2 and 1.3 only, ECDHE with AES-GCM
  and ChaCha20. The negative tests of the list are in the test suite (`tests/unit/test_security.py`,
  the API tests). pip-audit and pnpm audit: `make audit` (clean since 2026-10-29). `make security-check`
  repeats the scans and the browser check (scripts/security-check.sh). **2026-11-08:** Trivy over the
  images joined `make audit` (scripts/scan-images.sh). Its first run found Debian and Alpine packages the
  base images lagged behind on (apt, zlib, musl), pip's old vendored libraries in the Python image, and
  the PostgreSQL image's gosu built with an old Go (not run: the container starts as user 70). Fixed by
  moving the digests, `apt-get upgrade` / `apk upgrade` in the final stages and removing pip; the gosu
  findings are reported but not judged.

## Decisions (as of 2026-10-22)
1. **IdP:** none available yet. Local accounts are the standard sign-in: admins create them, people
   set password and TOTP through a one-time setup link. OIDC stays built in and is switched on by
   configuration once an IdP exists; local accounts then remain for break-glass.
2. **Sites and teams, software instead of systems:** the radar is an early warning for software
   stacks and never lists servers. A site is a location or independent unit (central hosting
   `bgk`, BGA in Bremen, …); sites never see each other's software or CVEs, and only admins see
   everything, across all sites and teams. A new site starts empty; an admin selects its Rapid7
   dynamic asset groups. Inside a site, teams own the software of the machines in their own
   asset groups and see only that software and its CVEs; site owners see everything, including
   software no team owns. Exposure comes from asset groups too.
3. **Linux:** Ubuntu, AlmaLinux and Oracle Linux are the main distributions (plus Debian); SUSE is
   one BGA host. The distro comes from the OS of the systems in the Rapid7 bulk export (used only
   during the import), so the connector moves from phase 3 to phase 1; for aggregate files it is inferred from package versions. Oracle
   Linux is matched through Oracle's OVAL feed, the others through OSV.
   *Changed on 2026-10-25, when implementing:* Ubuntu and AlmaLinux are matched through their
   own OVAL feeds too. OSV's Ubuntu and Debian records name source packages, not the binary
   packages Rapid7 reports, and Ubuntu's OSV archive is 791 MB; Canonical's OVAL names the
   binaries and is 12.5 MB per release. OSV stays for open-source ecosystems (phase 2). Debian
   follows with its package index.
   *Changed on 2026-10-26:* no Debian feed. The only Debian-based machines are 22 Kali Linux
   machines (vulnerability research and scanning), and Kali, a rolling distribution, publishes
   no advisories with fixed versions; Rapid7 covers them.
4. **Infrastructure:** host dcvmcp01 (Ubuntu 24.04.4 LTS, 10.150.118.228),
   `https://dcvmcp01.bgk-it.de:4444`; users through the NetScaler at `https://vr.cdc.bgk-it.de`
   (VIP on 443, SNIP 10.254.1.30). Port 4444 is open to the SNIP and the host itself only; the host is reached by SSH through a
   jump host. No
   corporate proxy: direct HTTPS out, DNS 10.150.127.133 and 10.150.127.134, domain
   `bgk-it.de`. TLS certificate on the host shared with the openwebUI and r7ivm stacks. Host
   name, addresses, port and Docker subnets are variables in `.env`. The SMTP relay is in use
   since 2026-11-23; the Teams channel is parked by management.
5. **UI language:** English (BSI advisories stay in German).
6. **Name:** `bgk-vuln-radar` (folder `bgk_vuln_radar`, Python package `bgk_vuln_radar`).
7. **Rapid7 data:** the Bulk Export API through pyR7ivm, once a day, not the Security Console
   API. Sites and teams select Rapid7 dynamic asset groups (by name, as the export has them);
   Rapid7 sites are not used, since agent-based machines are not in their location's site.

Added and confirmed on 2026-10-25:

8. **Rapid7 coverage:** each finding shows whether InsightVM has a check for the CVE, whether it
   found it on the team's machines, and whether there are Metasploit modules or a Rapid7 ETR post
   (section 5). Sources: the InsightVM vulnerability content API and the bulk export with the
   existing key, the Metasploit module metadata from GitHub, and the Rapid7 blog RSS. The Rapid7
   DB website is linked, never fetched: its terms of use forbid copying its content.
9. **No cache server for PostgreSQL:** PostgreSQL is tuned for its container and measured instead;
   a pooler or cache comes only when the thresholds under "Database performance" are reached.
10. **CI/CD:** CI stays as it is; a release pipeline (phase 2) builds, scans, tests and signs the
    images. An admin deploys them on the host with `install-update.sh`; the pipeline never
    deploys by itself. Both wait for a GitLab runner, which may come later on a separate machine
    from the admin team; until then `make check` runs before each release archive.

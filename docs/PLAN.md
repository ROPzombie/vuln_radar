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
- **CVE List V5 feeds:**
  - an hourly delta ZIP (~300 KB), cumulative since 00:00 UTC
  - a rolling 30-day `cves/deltaLog.json` (31 MB)
  - a 640 MB midnight baseline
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
    proxy; read-only, `cap_drop: ALL`, `no-new-privileges` containers; Docker secrets; systemd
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
   Rapid7 bulk export (inventory) · Teams/SMTP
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
| CVE List V5 (`CVEProject/cvelistV5`) | CVE 5.2 records: CNA `affected[]` (vendor, product, packageName, collectionURL, versions, defaultStatus), `cpeApplicability`, CVSS 4.0/3.1, CWE, references. Also the **CISA ADP Vulnrichment** container (SSVC; fills missing CVSS/CWE/CPE). | Latest hourly delta ZIP. Daily `deltaLog.json` reconciliation (closes the day-boundary gap). Baseline ZIP at bootstrap or after a >30-day outage. | 1 h | GitHub token (rate limit) |
| NVD API 2.0 | NVD CVSS/CWE, CPE configurations where NVD analyzed the CVE, vulnStatus | `lastModStartDate`/`lastModEndDate` with 15-min overlap, ≤ 50 req/30 s | 2 h | API key (free) |
| CISA KEV | Known exploitation, due date, ransomware use | Conditional GET (ETag), diff on `dateAdded` | 1 h | – |
| FIRST EPSS | Exploit probability and percentile | Daily CSV, conditional GET, history kept | 6 h | – |
| OSV.dev | Exact version ranges for open-source ecosystems and distro packages (Ubuntu, AlmaLinux, Debian, Red Hat, Rocky, SUSE, Alpine); includes GHSA, PyPA, Go, RustSec | Stream the global `modified_id.csv` (newest first) back to the cursor; fetch changed IDs only for ecosystems that occur in our inventories | 1 h | – |
| Oracle Linux ELSA (OVAL) | Fixed package versions per Oracle Linux release (`ELSA-…` → CVEs); OSV has no Oracle Linux | Conditional GET of `com.oracle.elsa-ol<N>.xml.bz2` for the releases in use, streamed bz2 with a size cap, defusedxml `iterparse`; diff by definition ID and version | 6 h | – |
| ENISA EUVD | EUVD IDs and aliases, `exploitedSince`, EU vendor/product data (NIS2 context) | `/api/search?fromDate=&toDate=&page=&size=`; needs a custom User-Agent (`/api/vulnerabilities` returns 403) | 2 h | – |
| BSI CERT-Bund WID (CSAF trusted provider) | German advisories (WID-SEC-W-…), product trees, fixed versions, remediation | ROLIE `bsi-wid-white.json` entries by `updated`; verify hash and signature | 2 h | – |
| CSAF providers from the BSI aggregator (Red Hat, Siemens, Schneider, ABB, CISA, …) | Vendor product status and fixes | Same CSAF connector, toggled per provider | 6 h | – |
| **Exploit-Index** (`securewithumer.github.io/Exploit-Index`, MIT; rebuilt daily ~02:35 UTC) | PoC and exploit references for ~152k CVEs, aggregated from GitHub, ExploitDB, Metasploit, Nuclei and Vulhub. Each GitHub link has a `safety_score` and a `trust_tier` (Verified / Unknown / Suspicious / Malicious). | Hourly check of `api/v1/index.json` (1.3 KB) `generated`. When it changes: conditional GET of `all.json` (69 MB, ETag), stream-parsed, then a per-CVE diff of the PoC set. This also catches new PoCs for old CVEs, which `recent.json` (published in the last ~8 days) misses. Then `cve/{id}.json` for matched CVEs, to get the breakdown by source. | 1 h check, data daily | – |
| Direct exploit feeds (phase 2, fallback and cross-check): Metasploit module metadata, ExploitDB CSV, Nuclei `cves.json`, PatchThis | The same signals straight from the source, in case Exploit-Index goes stale | Conditional GET + diff | 24 h | – |
| NVD CPE dictionary (Products API) | Candidate CPEs for identity resolution | `lastModStartDate` | weekly | API key |
| MSRC CVRF API v3.0 (phase 3) | Microsoft fixed builds and KBs per product | Monthly documents, selected by `CurrentReleaseDate` | 24 h + Patch Tuesday | – |

Not separate connectors:
- GHSA, because OSV already includes it.
- Vulnrichment, because it arrives inside the CVE records.
- VulnCheck KEV, which needs an account (optional later).

**Egress allowlist** (enforced per connector by the application; the same list serves a perimeter
firewall that filters by destination; there is no corporate proxy):
- GitHub: `api.github.com`, `github.com`, `raw.githubusercontent.com`, `release-assets.githubusercontent.com`
- NVD: `services.nvd.nist.gov`, `nvd.nist.gov`
- KEV and EPSS: `www.cisa.gov`, `epss.empiricalsecurity.com`
- OSV: `osv-vulnerabilities.storage.googleapis.com`, `api.osv.dev`
- Oracle Linux OVAL: `linux.oracle.com`
- Rapid7 bulk export (EU): `eu.api.insight.rapid7.com`, `s3.eu-central-1.amazonaws.com` (presigned
  export files)
- EUVD and BSI: `euvdservices.enisa.europa.eu`, `wid.cert-bund.de`
- Exploit feeds and MSRC: `securewithumer.github.io`, `gitlab.com`, `api.msrc.microsoft.com`
- The domains of any CSAF providers that get enabled
- The Teams webhook host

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
  - Records that fail to parse are quarantined (`ingest_error`) instead of failing the run.
  - Retries use backoff with jitter; each source has a circuit breaker.
  - Responses have size caps.
  - ZIP members are streamed, never extracted to disk, with a cap on decompressed size.
  - CSAF hashes and signatures are verified.
- **Source health:** last success, lag, and records per run compared with the 7-day median. Admins
  get an alert if a source is stale (more than 2× its interval) or suspiciously empty, because feeds
  break silently.
- **Bootstrap:** `bgk-vuln-radar bootstrap` loads the CVE baseline ZIP, KEV and EPSS once (and the NVD
  yearly 2.0 feeds in phase 2).

### 2. Normalization (`normalize/`)
- **Canonical `Vulnerability`**, merged by CVE ID.
  - Aliases: EUVD-, GHSA-, OSV IDs, WID-SEC-. Records without a CVE keep their own ID.
  - Fields: English text, state (published/rejected), dates per source, CWE, references (http/https
    only).
  - Metrics from every source, each with provenance. The displayed score prefers CNA 4.0 > CNA 3.1 >
    CISA-ADP > NVD.
  - SSVC, KEV, EPSS history, and exploit signals.
- **`AffectedEntry`** = key + range + quality:
  - key types: `cpe` (vendor:product), `purl` (type/namespace/name), `vp` (normalized vendor+product),
    `csaf` (product)
  - range as a `vers` string, with a quality of `exact`, `unparseable` or `missing`
  - `defaultStatus` and source
- **Range converters** to `vers`:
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
   - **Safety:** the export names asset groups, without IDs. A renamed group or a failed export
     would match nothing, so if a site's selection suddenly matches no machines, or less than
     half of the last run's, the radar keeps the previous stack and alerts the admins. Software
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
- Each run of a source creates an `inventory_import`; the diff against the previous run (added,
  removed, upgraded) decides what gets re-matched.
- **Noise filters** per site, defaulting to: ignore Microsoft Store packages and browser add-ons
  (Rapid7 `Type`), drivers and language packs; ignored rows stay visible and can be switched back.

**Distro context for Linux packages.** Distro packages are matched only against their distro's
advisories, never against upstream versions (backports).
- From the Rapid7 export: the OS of the systems the package was seen on, kept as the entry's
  platform, e.g. Ubuntu 24.04 → OSV `Ubuntu:24.04:LTS`, AlmaLinux 9.7 → `AlmaLinux:9`, Debian 13
  → `Debian:13`, SLES 15 SP2 → SUSE, Oracle Linux 9 → Oracle OVAL `ol9`. Exact. Software added
  by hand: the platform chosen.
- In aggregate files, inferred per row, and marked as inferred:
  - prefix `Ubuntu` → Ubuntu; release from markers like `ubuntu0.22.04` or `~24.04`; without one,
    matched against every Ubuntu release the site has, as *probable*
  - prefix `Debian` → Debian; release from `+debNNu…`
  - prefix `Linux` + `.alma` → AlmaLinux; `.0.N.el9` or `uek` → Oracle Linux; plain `.el9` → "EL9,
    Alma or Oracle": checked against both, *confirmed* only if both agree
  - prefix `Linux` without an `el` tag → SUSE-style; needs the distro set on the import
  - otherwise status "distro needed" and no matching
- Version comparison uses the distro's rules (dpkg for Ubuntu/Debian, RPM EVR for EL and SUSE).

**Identity resolution** (`identity/`), for everything that is not a distro package:
- **Normalizer** (`identity/normalize.py`):
  - casefold; strip legal suffixes (Inc., Corp., Ltd., GmbH, Co., LLC, AG), (R) and ™
  - remove bitness, architecture and locale tokens
  - split registry paths (`Google\Chrome` → google / chrome)
  - extract versions from names (`Python 3.14.0 …` → version hint `3.14.0`)
- **Resolver order.** Every result records a confidence and a reason.
  1. An explicit PURL, or a CPE from a CycloneDX/SPDX file or set by hand. Rapid7 CPEs only seed
     the candidates of step 4, and never apply to distro packages.
  2. Alias rules: a seeded list in the code base plus rules learned from the site's analyst
     decisions; rules can transform the version. Learned rules stay in their site, because they
     reveal what the site runs.
  3. Distro packages: see above.
  4. Fuzzy candidates from the NVD CPE dictionary and from the vendor/product strings seen in CVE
     records (rapidfuzz).
  5. Otherwise the component goes to the **review queue**.
- **Review queue UI:** ranked suggestions to accept, override or ignore (e.g. browser extensions).
  Each decision is stored as a rule that applies to all future imports of the site.

### 4. Matching and version evaluation (`matching/`)
- **Inverted index** over `AffectedEntry` keys. Matching runs per site and is triggered by:
  - an ingest batch: changed vulnerabilities × the software of every site
  - a new inventory import or a mapping change: those components × the window (phase 2: the full
    corpus)
- A finding is (site, software, vulnerability): the same CVE is a separate finding with separate
  triage in each site, visible to the teams that own the software.
- **Version verdict** via univers: `AFFECTED`, `NOT_AFFECTED` or `UNKNOWN` (unparseable range such
  as the Microsoft aka.ms URLs, missing versions, unknown scheme). `defaultStatus` is honoured.
- **Confidence:**
  - **confirmed**: PURL/CPE/alias key + AFFECTED
  - **probable**: key match + UNKNOWN
  - **possible**: fuzzy name match only
- Each finding stores its evidence (source, key, range, compared versions) for a "why matched"
  panel.
- **Microsoft:** a CPE match from CNA `cpeApplicability` stays "probable" until the MSRC connector
  (phase 3) resolves the fixed build.

### 5. Prioritization (`scoring/rules.py`; rules are editable per site and versioned)
- **P1 Act now:** confirmed or probable match AND (KEV OR EUVD exploited OR SSVC exploitation =
  active).
- **P2 Act soon:** a match AND (public exploit OR EPSS ≥ 0.10 OR SSVC exploitation = poc with
  automatable = yes OR CVSS ≥ 9.0).
  - "Public exploit" means a Metasploit module, an ExploitDB entry, a Nuclei template, a Vulhub
    environment, or a GitHub PoC with trust tier *Verified*.
  - *Unknown*-tier GitHub links (86 % of Exploit-Index links) are shown and used for sorting, but
    don't raise the priority on their own.
- **P3 Plan:** a match AND CVSS ≥ 7.0.
- **P4 Track:** all other matches.
- "Possible" matches are capped at P3 unless the CVE is in KEV.
- **Exposure modifier:** if the software is internet-facing (or in the DMZ, configurable) and the
  vulnerability is network-exploitable (CVSS `AV:N`), the finding moves up one level (P3 → P2,
  P2 → P1). Software without an exposure gets no modifier.
- Within a priority, findings sort by exposure, then number of installations, then EPSS, then
  CVSS.
- The UI shows which rule fired.

### 6. Events, radar window, notifications (`notify/`)
- **Events** (`finding_event`), extending VulnRadar's `state.py` `Change` types and stored in the DB:
  - NEW_FINDING
  - NEW_KEV
  - NEW_EXPLOIT
  - EPSS_SPIKE
  - SEVERITY_UP
  - NOW_AFFECTED
  - FIX_AVAILABLE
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

## Data model (PostgreSQL)
- **Ingestion:** `source_state`, `ingest_run`, `ingest_error`, `raw_record` (source, source_id,
  modified, sha256, payload JSONB)
- **Vulnerabilities:** `vulnerability`, `vuln_alias`, `vuln_metric`, `vuln_affected`,
  `exploit_signal` (cve, source, url, trust_tier, safety_score, first_seen), `epss_score` (cve, date,
  score, percentile), `kev_entry`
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
- **Findings:** `finding` (site, software, vuln, confidence, verdict, evidence JSONB, priority, status,
  assignee, justification, due), `finding_event`, `priority_ruleset` (site)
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
- exports: CSV with formula-injection escaping, JSON, CycloneDX VEX
- audit log

**Pages:**
A site switcher in the header chooses the site for all pages below; members of one site never
see another, admins also get "All sites". Every page shows only the software of the caller's teams
(all of it for site owners, site-wide roles and admins).

1. **Radar** (home): window selector, new and changed findings by priority, tiles (P1/P2, KEV hits,
   new exploits, internet-facing software), counts per team, source-health strip.
2. **Findings**: virtualized table with filters (team, platform, exposure, priority, status, KEV,
   EPSS, CVSS, confidence, vendor). Bulk triage: new → acknowledged → in progress → mitigated / not affected /
   risk accepted (with justification).
3. **Finding detail**:
   - description as plain text, scores per source, exploit signals (PoC links grouped by source
     and trust tier)
   - "why matched" evidence, the software entry with platform, exposure and installations
   - linked BSI and EUVD advisories, event timeline, triage history
4. **Software**: the team's (or site's) software stack by platform and exposure; inventory
   sources, upload wizard, imports with diff and report; "Add software" form and bulk paste for
   appliances and the like; noise filters; for site owners, the unassigned software.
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
   - source attribution page (includes the NVD notice its terms require)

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
  host names, IPs or MACs) and deletes the files after the import, also after a failed one.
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
- **Backups:** nightly encrypted `pg_dump` from a systemd timer; restores are tested.

**Supply chain and CI**
- **Pinning:** hash-pinned `uv.lock`; pnpm with frozen lockfile and `minimumReleaseAge`; Renovate
  with a release-age delay.
- **Scanners:** pip-audit/osv-scanner, Trivy, gitleaks, Semgrep.
- **Dogfooding:** the build produces the app's own CycloneDX SBOM, which is imported into the app
  itself.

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
│   │   ├── sources/  … oracle_oval;  inventory/ (rapid7 connector, aggregation, teams, scopes)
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
| 0 Foundation (done) | Repo skeleton; CI (lint, types, tests, scans); compose stack with hardened nginx/CSP; DB + migrations; local accounts with setup links, optional OIDC; **sites with strict separation** and site roles; audit log; worker framework with source health; KEV connector |
| 1 MVP radar | **Access:** **teams** with members and roles, also from IdP groups (done); team scopes by Rapid7 asset group (done); unassigned software for site owners (done). **Sources:** CVE List V5 (+ADP), NVD, EPSS, OSV, **Oracle Linux OVAL**, EUVD, **Exploit-Index**. **Inventory:** **Rapid7 Bulk Export through pyR7ivm** (done: sites select Rapid7 asset groups and start empty; aggregated to software per platform and exposure; exposure from asset groups; no systems stored; Software page), file imports (Rapid7 software export and SBOM presets, generic CSV), **software added by hand** (appliances), noise filters, distro context, normalizer, alias rules, review queue. **Matching:** version verdicts per distro, P1–P4 with exposure modifier. **Pages:** Radar, Findings, Detail, Software, Mapping, Site settings. **Notifications:** daily digest per team and per site by email and Teams. |
| 2 Depth | BSI WID and CSAF providers; direct exploit feeds (fallback and cross-check for Exploit-Index); CycloneDX/SPDX; full-corpus backfill on import; triage workflow + VEX export; rules editor; API tokens for scripted uploads |
| 3 Integrations | MSRC build-level verdicts; ticket export; optional on-prem Ollama suggestions for unmapped components |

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
- **Matcher accuracy:** a labelled sample of about 100 component/CVE pairs from the BGA inventory,
  with ≥ 90 % precision for "confirmed". Cross-check overlapping CVEs against the Rapid7 findings.
- **Security:**
  - header check with `curl -sI`; ZAP baseline scan; Playwright runs with zero CSP violations
  - negative tests must be rejected: no CSRF token → 403; viewer on an admin endpoint → 403;
    another site's or another team's data → 404; oversized or malformed CSV; XML entity bomb
    (OVAL included)
  - Trivy, pip-audit and osv-scanner report clean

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
4. **Infrastructure:** host dcvmcp01 (Ubuntu 24.04.4 LTS, 10.150.118.228),
   `https://dcvmcp01.bgk-it.de:4444`; users through the NetScaler at `https://vr.cdc.bgk-it.de`
   (VIP on 443, SNIP 10.254.1.30). Port 4444 is open to the SNIP and the host itself only; the host is reached by SSH through a
   jump host. No
   corporate proxy: direct HTTPS out, DNS 10.150.127.133 and 10.150.127.134, domain
   `bgk-it.de`. TLS certificate on the host shared with the openwebUI and r7ivm stacks. Host
   name, addresses, port and Docker subnets are variables in `.env`. Still open: SMTP relay,
   Teams channel.
5. **UI language:** English (BSI advisories stay in German).
6. **Name:** `bgk-vuln-radar` (folder `bgk_vuln_radar`, Python package `bgk_vuln_radar`).
7. **Rapid7 data:** the Bulk Export API through pyR7ivm, once a day, not the Security Console
   API. Sites and teams select Rapid7 dynamic asset groups (by name, as the export has them);
   Rapid7 sites are not used, since agent-based machines are not in their location's site.

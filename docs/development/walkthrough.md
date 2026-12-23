# A CVE, step by step

This page follows one CVE from the moment the CVE Program publishes it to a finding in a
site, a P1 mail and the browser, and names every function on the way. Read it with the
source open. The file paths are relative to `backend/src/bgk_vuln_radar/`.

The example: a site has an entry *Acme Widget 1.0*, and a new CVE record says that Widget
before 2.0 is affected. Two days later CISA adds the CVE to its catalogue of exploited
vulnerabilities.

## 1. The schedule fires

`worker/app.py`, `build_app()`: at start, every connector in `sources/registry.py` is
registered as a periodic job with the cron line of its class
(`CveListV5.schedule = "50 * * * *"`). At ten to the hour Procrastinate queues the task
`ingest_source(source="cvelist")` on the queue `ingest`, which only `worker-egress` works.

The task creates the connector and hands it to `run_connector()`.

## 2. A run of the connector

`sources/runner.py`, `run_connector()`:

1. **Take the source.** `_start_run()` sets `source_state.lease_until` for this source in
   one `UPDATE … WHERE lease_until IS NULL OR lease_until < now()`. If another run holds the
   lease, the row does not match and this run ends as `skipped`. If the lease had run out, a
   run still marked `running` is dead: `_interrupt()` marks it interrupted. The new run's row
   in `ingest_run` is written in the same transaction as the lease.
2. **Build the context.** A `FetchContext` (`sources/base.py`) carries the cursor and the
   HTTP validators the last successful run left in `source_state`, and a `FeedClient`
   (`sources/http.py`) bound to the connector's `allowed_hosts`.
3. **Fetch.** `connector.fetch(ctx)` is an async generator. `CveListV5.fetch()`
   (`sources/cvelist.py`) asks GitHub for the releases since the cursor, downloads the delta
   archive into the staging directory, and yields one `FeedRecord(source_id="CVE-…",
   payload=<the record's JSON>)` per CVE record in it. A record it cannot use becomes a
   `RecordProblem` instead of an exception: one bad record does not fail the run.
4. **Store in batches.** `_batches()` groups what the generator yields by 500; `_store()`
   upserts each batch into `raw_record`, keyed by `(source, source_id)`, with the SHA-256 of
   the payload's canonical JSON. A row is rewritten only where the hash differs, so the count
   of changed records is exact and running again costs nothing. Problems go to
   `ingest_error`. With every batch the lease is renewed.
5. **Finish.** Only now are the cursor and validators written to `source_state`, with
   `last_success_at`. If `fetch()` raises, `_record_failure()` logs the failure and the
   cursor stays where it was: the next run starts from the same place.

Back in the task: the run stored changed records and the feed has a normaliser, so
`defer_normalize(app, "cvelist")` queues the next step.

> The `FeedClient` is where a feed's host is checked. `_check()` refuses any URL, and any
> redirect target, that is not HTTPS to one of the connector's hosts; responses are capped in
> size after decompression; credentials are attached per host and never follow a redirect.

## 3. Normalisation

`normalize_source(source="cvelist")` runs on `worker`, which has no way out.
`normalize/runner.py`, `normalize()`:

1. It reads `source_state.normalized_through`, the last ingest run whose records are
   normalised, and takes the raw records of every finished run after it, 1,000 at a time,
   ordered by `source_id`. Each batch commits on its own.
2. For each batch it calls the feed's normaliser from `NORMALIZERS`, here `_cve5()`.
3. `_cve5()` calls `parse_cve5()` (`normalize/cve5.py`) for each record. That returns the
   row for `vulnerability` (title, dates, CWEs, references), the CVSS and SSVC metrics
   (`normalize/cvss.py`), and one row per affected product for `vuln_affected`.
4. An affected product is stored under a **lookup key**: `vp_key()` (`normalize/keys.py`)
   makes `acme:widget` from the record's vendor and product. Its version statement becomes a
   list of intervals in `ranges` (`normalize/ranges.py`): here one interval with
   `fixed: "2.0"` and status `affected`.
5. The rows are written with `core/bulk.py`: `upsert_rows()` for `vulnerability`,
   delete-and-`copy_rows()` for this feed's rows in `vuln_metric` and `vuln_affected`. Other
   feeds' rows for the same CVE stay; which CVSS score is shown is chosen among all feeds'
   metrics (`display_columns()`).

Then, in the task: the CVE list names products, so `maintain_product_names()`
(`identity/index.py`) adds *Acme Widget* to `product_name` if it is new, and
`defer_match(app)` queues a matching of all sites.

## 4. Matching

`match()` without a site queues one job per site; each runs `match_site()`
(`matching/engine.py`) for its site, one at a time. For our site:

1. **Entries.** `_entries()` reads the site's `software` rows and decides where each is
   looked up. A package of a Linux distribution is looked up under its distribution's
   advisories; everything else by name. For *Acme Widget*, `Resolver.resolve()`
   (`identity/resolve.py`) tries the site's mapping rules, then the radar's alias list
   (`identity/seeds.py`), then the product of the same canonical name in `product_name`. It
   returns the key `("vp", "acme:widget")`.
   `_batches()` then cuts the entries into batches by what matching them brings into memory
   (`_weights()`: the affected-product rows under their keys and the findings they have). The
   steps below run per batch, and each batch is committed by itself: the worker holds one
   batch, whatever the site's size. Our site is one batch.
2. **Statements.** `_statements()` reads every `vuln_affected` row under the batch's keys.
   Each row is one `Statement`: what one feed says about one product and one CVE.
3. **Verdicts.** `_evaluate()` calls `evaluate()` (`matching/verdicts.py`) for the installed
   version against each statement. `1.0` lies below `fixed: "2.0"`: `AFFECTED`. The
   comparison itself is `matching/versions.py`, by the rules of the statement's version
   scheme. `combine()` joins the outcomes of all statements on the CVE; "not affected" makes
   no finding. `AFFECTED` gives a `confirmed` finding, a statement that could not be fully
   read (or a machine whose release had to be guessed) a `probable` one.
4. **Facts and priority.** `_facts()` collects what the priority depends on: KEV, EPSS, the
   CVSS score and vector, public exploits, SSVC. `assess()` (`matching/priority.py`) turns
   them and the entry's exposure into P1 to P4 with a reason, here `P2, "CVSS 9.8"`.
5. **Write.** `_write()` compares with the findings the batch's software has. This pair of software and
   CVE is new: a `finding` row, and a `finding_event` of kind `new`. Had the site just been
   matched for the first time, the finding would be written without an event: a baseline is
   listed, not announced.

After the last batch, findings whose software is gone are resolved, and `match_site()`
records in `site_match` when it ran and which feeds had data. That record is written last: a
matching that stops between two batches leaves it as it was, so the next one decides by the
same last matching what is news, and does the rest. After
it, `refresh_review()` (`identity/review.py`) updates the site's list of software names that
resolved to nothing. The matching found news, so the task queues `alerts`.

## 5. Two days later: the CVE is exploited

The connector `cisa_kev` (`sources/kev.py`, the simplest connector, worth reading first)
fetches the catalogue at seven past every hour with a conditional request. The answer is no
longer 304: one entry is new, one record changes in `raw_record`. Its normaliser `_kev()`
writes `kev_entry`, a matching follows.

This time the verdict is the same, but `_facts()` finds the CVE in KEV and `assess()`
returns `P1, "in CISA KEV"`. `_write()` sees an existing finding whose priority went up
because of news about the vulnerability: it updates the finding and writes an event of kind
`raised`, with the priority before. Nothing else about the finding changes; if somebody had
set it to *in progress*, it stays so. Had its risk been accepted, the raise would end the
acceptance (`triage.py`).

## 6. The mail

`alerts` runs on `worker-egress`. `notify/send.py`, `send_alerts()`:

1. It reads the `finding_event` rows of priority P1 that are not marked as mailed, by site.
2. `scopes()` (`notify/recipients.py`) gives, for each site and team, who wants P1 mails:
   users who switched them on and may still see that site or team, and the shared mailboxes
   its owners entered.
3. `alert_report()` and `render_alert()` (`notify/report.py`) build the mail from the Jinja2
   templates in `notify/templates/`, once per language.
4. `deliver()` (`notify/mail.py`) sends one message per recipient over one connection to the
   relay. The outcome goes to `mail_log`; the events are marked only if the mails went out.

The digest on the next weekday morning (`send_digests()`) reports the same event again, among
everything since the last digest.

## 7. The browser

The Findings page (`frontend/src/pages/FindingsPage.tsx`) asks
`GET /api/sites/{slug}/findings`. In `api/routes/findings.py`, `list_findings()` gets a
`SiteAccess` from `site_access("viewer", teams=True)`: the caller's role in this site, or a
404. A member of a team only sees the findings of software their team owns. The rows are
returned as `FindingOut` (`schemas/findings.py`).

Opening the finding calls `get_finding()`, which adds the evidence the matching stored: the
statements that decided, with their source and the interval that matched. That is what the
drawer shows under **Why it matched**.

## Do it yourself

With the development setup from [Setup](setup.md) and a worker running:

```sh
cd backend
uv run bgk-vuln-radar ingest cisa_kev     # step 2, in this process; queues step 3
uv run bgk-vuln-radar sources             # the run, its record counts, the source's health
```

The worker's log shows `normalize.finished` and `match.finished` with their counts. With
only KEV loaded the matching finds nothing: findings need the affected products, which come
with the CVE list, and that is the big load ([Setup](setup.md)).

The whole path on a small scale, without the network, is what the tests run. To step through
a connector in a debugger, start from its unit test (`tests/unit/test_kev.py`): it builds a
`FetchContext` whose client answers from a fixture. For everything after it, the scenario in
`tests/findings_scenario.py` sets up exactly this page's example (a site with *Acme Widget
1.0* and CVEs against it), and `tests/integration/test_matching.py` and `test_mail.py` take
it from there.

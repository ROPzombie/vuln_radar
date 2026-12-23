# Recipes

How the usual changes are made, step by step. Each recipe ends with what to test; the
checks before a hand-over are in [Releasing](releasing.md). Paths are relative to
`backend/src/bgk_vuln_radar/` unless they start with another folder.

## A new feed

A feed is three things: a connector that fetches it, a normaliser that reads its records
into tables, and whatever uses those tables. Take `sources/kev.py` and `_kev()` in
`normalize/runner.py` as the model: they are the smallest pair.

1. **Look at the real feed first.** Its size, its format, whether it supports conditional
   requests (`ETag`, `Last-Modified`), where it redirects to, what its terms ask for. Save a
   small sample as a fixture in `backend/tests/fixtures/`.
2. **Write the connector**, `sources/<name>.py`: a subclass of `Connector` with `name`,
   `title`, `schedule` (cron, UTC; pick a minute no other feed uses), `interval`,
   `allowed_hosts`, and `fetch()`.
   - Fetch through `ctx.client` only, with a `max_bytes` for every request. Large files go
     to `ctx.staging_dir` with `ctx.client.download()`; delete them when done.
   - Yield a `FeedRecord` per record, with an ID that is stable from run to run. Yield a
     `RecordProblem` for a record you cannot use. Raise `FeedFormatError` when the feed as a
     whole does not look right: a run that fails stores nothing.
   - Update `ctx.etag`, `ctx.last_modified` and `ctx.cursor` as you go; call
     `ctx.mark_not_modified()` on a 304. The runner saves them only if the run succeeds.
   - A feed that only ever shrinks by accident deserves a guard like KEV's `MAX_SHRINK`.
3. **Register it** in `sources/registry.py`. Scheduling, the lease, storing, retries and the
   Sources page come with that.
4. **Give it tables** in `models/`, with a migration (below).
5. **Write the normaliser.** A function that turns one raw record into rows goes into
   `normalize/simple.py` (or a module of its own if it is long), raising `RecordError` for a
   record it cannot read. In `normalize/runner.py`, add a function that takes a batch,
   writes the rows with `upsert_rows` or delete-and-`copy_rows`, and returns the number of
   unusable records; enter it in `NORMALIZERS`.
6. **Use the data.** A new fact for priorities goes through `Facts` and `_facts()` in the
   matching ([Code map](code_map.md)); a new statement about affected products goes into
   `vuln_affected` under a key the matching looks up.
7. **Tell the host.** The feed's hosts go into the table in
   [DEPLOYMENT.md, "Firewall requirements"](../../DEPLOYMENT.md#firewall-requirements), with
   the date; describe the feed in a numbered step there, as the others are.

Test: the connector against the fixture with a mock transport (`tests/unit/test_kev.py` is
the model): records, a bad record, a 304, a damaged feed. The normaliser with a few records
in an integration test. Then **run it once against the real source** ([Tests](testing.md),
"Checking a connector against the real source"): mocks answer the way you expect, servers do
not.

When a feed brings findings, its first load must not be news. That comes with the machinery
(`_feeds_with_data()` in `matching/engine.py`) as long as the feed has a row in
`source_state` and a normaliser; check it with a test like
`test_findings_a_feed_brings_with_its_first_data_are_baseline`.

## A new site for the news board

1. Check its feed: items, whether the text names CVE IDs, what `robots.txt` says about the
   article pages, whether an article can be read without consenting to anything.
2. Add a `Feed` to `FEEDS` in `sources/news.py`: `hosts` are the feed's host and the hosts its
   articles are on (links elsewhere are shown as text); `fetch_articles=True` only if the
   feed carries teasers and the articles may be read; `counts=False` for a service that notes
   every product update; `kind="authority"` for one whose notice is an announcement alone.
3. Run the connector against the real feeds and look at what arrived per feed
   ([Tests](testing.md)). One CVE on nearly every article of a site means the page around the
   article is being read.
4. The new hosts need a firewall rule and a line in DEPLOYMENT.md, step 30.

## A change of the schema

1. Change the model in `models/`. A new table's module must be imported in
   `models/__init__.py`.
2. Write the migration. With a development database at the current schema:

   ```sh
   cd backend
   uv run alembic revision --autogenerate -m "what changes" --rev-id 0028
   ```

   That writes `migrations/versions/<date>_0028_what_changes.py`. Read it: autogenerate
   misses check constraints and data, and names nothing. Give constraints their names with
   `op.f("ck_<table>_<name>")`, add a `server_default` to every new column that is not
   nullable (the table has rows), write the docstring that says why, and write the
   `downgrade()`.
3. Apply it and compare: `uv run bgk-vuln-radar migrate`, then
   `uv run bgk-vuln-radar check-schema`.
4. **Never change a migration that has run on the host** ([Rules](rules.md), rule 4). Fix it
   with the next one.

Test: `test_the_schema_matches_the_models` runs in every `make check`. `make smoke` runs all
migrations on an empty database.

If the application's role needs rights on a new table beyond reading and writing rows, see
`core/dbroles.py`; normally it does not.

## A new endpoint

1. **Bodies** in `schemas/<resource>.py`: a `RequestModel` for what comes in (unknown fields
   are refused), a `ResponseModel` for what goes out. Use the types of `schemas/common.py`
   (`Slug`, `MailAddress`, …) so that limits are the same everywhere.
2. **The route** in `api/routes/<resource>.py`. Ask for what it needs:
   - `auth: Auth` for any signed-in user, `admin: AdminAuth` for admins;
   - `access: Annotated[SiteAccess, Depends(site_access("analyst"))]` for anything under
     `/api/sites/{slug}`, with the lowest role that may call it; with `teams=True`, limit the
     query to `access.team_roles` unless `access.whole_site`;
   - `db: DbSession`, `settings: AppSettings`, `request: Request` for the audit context.
3. A route that changes something calls `audit.record()` before `db.commit()`.
4. A route that changes what a matching depends on queues one:
   `await defer_match(request.app.state.jobs, access.site.id)`.
5. A new module is added to the list in `api/app.py`.
6. `make openapi` regenerates `backend/openapi.json` and `frontend/src/api/schema.d.ts`.

Test, in `tests/integration/`: the answer for someone who may call it, 403 or 404 for
someone who may not (another site, a team member, a viewer), 422 for a bad body, and the
audit entry. `conftest.py` has `login()` for an admin and `sign_in_as()` for a user with
roles.

## A new page

1. A component in `frontend/src/pages/`, exported by name.
2. A route in `src/router.tsx` (`lazyRouteComponent`); admin pages go under `adminRoute`.
3. A menu entry in `src/components/AppLayout.tsx`: the path in `NavPath`, the item in
   `ITEMS` or `ADMIN_ITEMS`.
4. Data through the typed client and TanStack Query:

   ```tsx
   const board = useQuery({
     queryKey: ["news", hours],
     queryFn: async () => unwrap(await api.GET("/api/news", { params: { query: { hours } } })),
   });
   ```

   `<QueryState isPending={…} error={…} />` shows the spinner and the error. A mutation
   updates or invalidates the queries it changes.
5. Text from the API is rendered as text; links from data go through `ExternalLink`.
6. No introductory paragraph under the title ([Rules](rules.md), conventions).

Test: logic worth testing goes into a pure function in `src/lib/` or an exported helper,
with a `*.test.ts(x)` next to it. `make check` type-checks and builds; `make security-check`
opens the page in a browser and fails on a CSP violation or a page error.

## A mail, or its wording

Each mail is three templates in `notify/templates/` (`<kind>.subject.j2`, `.txt.j2`,
`.html.j2`) and its words in `words.en.j2` and `words.de.j2`. The subject and text templates
import the wording by that name; the HTML template imports `words.<language>.html.j2`, the
same file read so that what its macros insert is escaped ([Rules](rules.md), rule 13).

- **Wording only:** change both `words.*.j2`. German uses *Verwundbarkeit* for a
  vulnerability and *Schwachstelle* for a weakness.
- **A new value in a mail:** add it to the dictionary the templates get (`context()` in
  `notify/report.py` or `notify/news.py`) and name it in the comment at the top of the
  `.txt.j2` template, which lists the values. The templates are strict: a name that does not
  exist is an error, not a gap.
- **A new mail:** a kind in `MAIL_KINDS` (`models/mail.py`, with a migration for the check
  constraint), a function that decides what is due and to whom, `render_words()` for the
  text, `deliver()` for the sending, a `MailLog` row for the outcome, and a task on the queue
  `notify`. `notify/news.py` is the most recent example.

A host can replace any template by a file of the same name in its `mail-templates/` folder,
so keep the names of the values stable.

Test: render with `render_words()` and assert on the text (`tests/unit/test_mail_words.py`);
the sending against `FakeRelay` (`tests/fake_smtp.py`). On the host, `bgk-vuln-radar mail
digest <site>` and `mail news` print a mail without sending it.

## Refreshing the names of CWEs

The Lookup page names weaknesses from `frontend/src/data/cwe-names.json`. MITRE publishes
its catalogue a few times a year (`cwec_latest.xml.zip`); `scripts/cwe-names.py` rebuilds the
file from a download. The download is foreign data: keep it in a folder of its own and run
the script with `python -I`.

## A setting

1. A field in `Settings` (`core/settings.py`) with a default and a comment that says what it
   does. Docker Compose passes an unset variable as an empty string: add the field to
   `_empty_is_unset`, or validate it so that `""` means the default.
2. A secret gets its name in `SECRET_SETTINGS` at the top of that module, which makes it
   readable from `RADAR_<NAME>_FILE`, and a secret file in `docker-compose.yml` like the
   others.
3. `RADAR_<NAME>: ${<NAME>:-}` in `docker-compose.yml`, for every service that reads it
   (`api`, `worker`, `worker-egress` are separate lists).
4. A commented line in `.env.example`, and a sentence in the step of DEPLOYMENT.md it
   belongs to.

## A background job

1. A task in `build_app()` (`worker/app.py`). Its queue decides where it runs: `ingest` and
   `notify` on `worker-egress` (network), `maintenance`, `import` and `match` on `worker`
   (no network). What parses foreign data goes on `worker`.
2. A `queueing_lock` if a second waiting copy is pointless, a `lock` if two must not run at
   once, `retry=RETRY` if trying again helps.
3. `@app.periodic(cron=…, periodic_id=…)` for a schedule (UTC). For a time of day in German
   time, schedule both UTC hours and check the local hour in the task, as `digest` does.
4. To queue it from the API, add a `defer_…()` helper next to the others and call it with
   `request.app.state.jobs`.

A task must be safe to run twice: jobs are retried, and a worker can be stopped halfway.

## A change that changes findings

A different reading of versions, a new rule in the matching, a changed priority: all of
these change findings of every site with the next matching.

1. Say what it is for in the docstring of the module, with the case that made it necessary.
   The matching's rules are all listed in the docstring of `matching/engine.py`.
2. A test with that case, in `tests/unit/test_matching_rules.py` or
   `tests/integration/test_matching.py`.
3. If stored data has to be read again for it, raise the version that says so
   ([Rules](rules.md), rule 5).
4. After the deploy, count what changed: the queries in DEPLOYMENT.md, step 26, compare the
   open findings before and after. A change that resolves or creates thousands of findings
   wants a second look before anybody is mailed about it.

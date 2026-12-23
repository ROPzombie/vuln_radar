# Tests

## Running them

```sh
sh scripts/dev-db.sh start
export TEST_DATABASE_URL="$(sh scripts/dev-db.sh url)"
make check                                              # everything, as a hand-over needs it
(cd backend && uv run pytest tests/unit)                # the fast part, no database
(cd backend && uv run pytest tests/integration/test_matching.py -k windows)
(cd frontend && pnpm run test)
```

Tests marked `db` need `TEST_DATABASE_URL` and are skipped without it. The session creates a
database of its own, migrates it with the real migrations and drops it at the end; every
test starts with empty tables. Tests marked `live` talk to a real feed and run only with
`--live`.

`pytest` runs with `-W error::DeprecationWarning` in `make check`: a deprecation in a
dependency fails the run, on purpose, so that it is seen when the dependency is updated.

## Where the tests are

| Path | Holds |
|---|---|
| `backend/tests/unit/` | one file per module or topic, no database: connectors against fixtures, normalisers, version comparison, verdicts, settings, middleware, the wording of mails |
| `backend/tests/integration/` | against PostgreSQL: the API with roles, a connector's run with its bookkeeping, normalisation, matching, mail, the news board |
| `backend/tests/conftest.py` | the fixtures everything shares |
| `backend/tests/*.py` (not `test_*`) | scenarios and fakes, below |
| `backend/tests/fixtures/` | samples of real feeds |
| `frontend/src/**/*.test.ts(x)` | next to what they test: the pure functions in `lib/`, some components |

## Fixtures

| Fixture | Gives |
|---|---|
| `settings` | `Settings` for the test database |
| `sessionmaker` | a session factory on empty tables: ask for it in every `db` test |
| `client` | an `httpx.AsyncClient` on the application as a browser at `https://radar.test` sees it; the IdP is a mock, jobs are queued in the test database and not run |
| `make_admin` | a function that creates a local admin who has finished the setup |
| `login(client, admin)` | signs the admin in; returns the session info with the CSRF token |
| `sign_in_as(client, sessionmaker, settings, name=…, site_roles=…, team_roles=…)` | creates a user with those roles and signs them in; returns the CSRF token |
| `create_site()`, `create_team()` | a site, a team |

A request that changes something needs the token: `headers={"X-CSRF-Token": csrf}`.

## The matching tests run twice

A site is matched a batch of its software at a time, and what a matching finds, resolves and
reports as news must not depend on where the site was cut. So every test in a file named in
`MATCHING_TESTS` (`conftest.py`) runs twice: with the site in one batch, as the small sites
of the tests always are, and with a batch per software entry. A new test file that runs a
matching belongs in that list. `integration/test_matching_batches.py` holds the tests of the
cutting itself, and of a matching that stops between two batches.

`Recorded` (`conftest.py`) stands in for a module's `log` where a test asserts a log line:
`monkeypatch.setattr(worker, "log", log)`, then `log.events`.

## Scenarios and fakes

Use these instead of building data by hand: they are what the other tests mean by "a site
with findings".

| Module | Gives |
|---|---|
| `findings_scenario.py` | `two_teams()`: site BGA, teams Linux and Windows, *Acme Widget 1.0* and *Acme Gadget 4.0* with CVEs against them, matched. `cve()` adds a CVE with a fixed version. |
| `matching_scenario.py` | `add_software()`, `FakeDistros` and `load_distro_feeds()` for distro packages |
| `news_scenario.py` | `tell()`: articles as the normaliser stores them; `ORDINARY`: twelve days of everyday headlines, so that the board can tell common terms from names |
| `rapid7_export.py`, `rapid7_api.py` | a Rapid7 bulk export on disk with machines and software; a fake InsightVM |
| `cvelist_feed.py`, `nvd_api.py`, `bsi_wid_feed.py`, `msrc_feed.py` | fake upstreams (`FakeGitHub`, `FakeNvd`, `FakeBsi`, `FakeMsrc`) that answer like the real ones, with builders for their records |
| `fake_idp.py` | an OIDC provider for the sign-in tests |
| `fake_smtp.py` | `FakeRelay`: records the mails it was sent, refuses chosen recipients, can be down |

## What to test for a change

| Change | Test |
|---|---|
| a connector | against a fixture through `httpx.MockTransport`: the records, a bad record, "not modified", a damaged feed, the cursor after the run. Then a run against the real source (below). |
| a normaliser | the rows for a few records, including one it must reject |
| a rule of the matching | the case that made the rule necessary, by name; and that a case next to it still behaves as before. In a file of `MATCHING_TESTS`, so that it holds however the site is cut. |
| a job, its lock or its retries | the rows of `procrastinate_jobs` after it was queued; for the order of jobs, a worker on the test database (`work()` in `integration/test_match_queue.py`) |
| an endpoint | who may call it and who may not (another site: 404; too low a role: 403), a bad body, the audit entry |
| anything a team member can reach | that they see their teams' things only |
| a mail | who gets it and who does not; the text for one recipient; what happens when the relay is down |
| a migration | nothing to write: `test_the_schema_matches_the_models` and `make smoke` cover it |

Name a test after what it guarantees, in a sentence:
`test_a_failed_run_keeps_the_cursor`, not `test_run_connector_error`. The names are the
list of what the radar promises; [Rules](rules.md) quotes them.

Time: code that depends on the clock takes `now` as an argument (`send_digests(…, now)`,
`build(…, now=…)`), so a test passes the time it means. Where a test would otherwise depend
on the weekday it runs on, it replaces the one function that looks at the clock (the `by_day`
fixture in `test_news_mail.py`).

## Checking a connector against the real source

A connector's tests answer the way its author expects. Real servers do not: the first
version of the news connector passed every test and failed on five things only the sites
showed (a 406 to its `Accept` header, a redirect to another host, a consent page read as an
article, a side column's CVE IDs on every article, articles never retried). So a new or
changed connector is run once against its source before it is handed over.

```sh
sh scripts/dev-db.sh createdb radar_dev            # once; then the exports from Setup
cd backend
uv run bgk-vuln-radar migrate
uv run bgk-vuln-radar ingest <name>                # two or three times: the first run, then an unchanged feed
```

Then look at what it did, in the development database:

```sql
-- the runs, and what each could not do
SELECT id, status, records_seen, records_changed, problems, left(message, 100) FROM ingest_run WHERE source = '<name>' ORDER BY id;
SELECT source_id, left(error, 150) FROM ingest_error ORDER BY id DESC LIMIT 20;
-- what arrived: enough records, and the fields the normaliser needs in them
SELECT count(*), count(*) FILTER (WHERE payload ? '<a field>') FROM raw_record WHERE source = '<name>';
```

What to look for: a second run that stores nothing new (`records_changed` 0, or
`not_modified`); no problems you cannot explain; a value that is on nearly every record,
which usually means it comes from the page around the data and not from the data. When a
query joins records to a child table, count with `count(DISTINCT …)`.

The `live` tests (`uv run pytest --live -m live`) do a small part of this for the feeds that
have one; they are not part of `make check`, because they need the network and the sources'
goodwill.

Be a good guest: the sources are run by others, some of them by volunteers. A handful of
runs is a check; a loop is a load test of somebody else's server.

## The checks that are not tests

`make smoke` and `make security-check` find what tests cannot: a build that fails inside the
image, a migration that fails on an empty database, a container that dies after starting, a
page that violates the Content Security Policy. [Releasing](releasing.md) says when to run
them.

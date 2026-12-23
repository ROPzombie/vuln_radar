# Rules every change keeps

These are what the existing code guarantees. Most have tests that fail when one is broken;
the tests named with each rule show how. The test files are under `backend/tests/`.

## Access

**1. Sites are separate.** Everything that belongs to a site carries `site_id`, and nobody
sees a site they have no role in: not its findings, not its software, not its name.

- A route under `/api/sites/{slug}` takes its `SiteAccess` from `site_access(minimum)`
  (`api/deps.py`). A site the caller has nothing to do with answers 404, like one that does
  not exist.
- A route that lets team members in (`teams=True`) must limit what it shows and changes to
  the software their teams own, unless `access.whole_site`.
- A question across sites uses `visible_findings` or `visible_software` from
  `core/access.py`, never a filter of its own.
- Vulnerability data has no site and is visible to every signed-in user. Nothing about a site
  goes into it.

Tests: `test_sites_are_separate` (`integration/test_sites_api.py`),
`test_a_finding_of_another_site_or_team_is_not_found` and
`test_team_members_see_their_teams_findings_only` (`integration/test_findings_api.py`),
`test_team_members_see_their_own_software_only` (`integration/test_inventory_api.py`),
`unit/test_site_access.py`.

**2. Every write from the browser proves where it comes from.** A request that changes state
carries the session's CSRF token in a header (`api/deps.py`) and an `Origin` that is the
radar's own (`api/middleware.py`). Request bodies derive from `RequestModel`
(`schemas/common.py`): unknown fields and NUL bytes are refused, not ignored.

Tests: `test_cross_origin_writes_are_refused` (`unit/test_middleware.py`),
`test_logout_needs_the_csrf_token_and_ends_the_session`, `test_unknown_fields_are_rejected`
(`integration/test_auth_api.py`), `test_nul_in_a_request_body_is_a_validation_error`
(`unit/test_security.py`).

**3. What changes who may do what, or what people are told, is audited.** Call
`audit.record()` (`core/audit.py`) in the same transaction as the change. The table only
takes new rows: a trigger refuses updates and deletes even for the database's owner, and the
application's role cannot change the schema.

Tests: `test_audit_log_refuses_changes_even_for_the_owner`,
`test_app_role_can_add_but_not_remove_audit_entries`, `test_app_role_cannot_change_the_schema`
(`integration/test_database.py`).

## The database

**4. A migration that has run anywhere is never edited.** A change of the schema is a new
migration. Once, a column was added to a migration that had already run on the host: the
host's database never got it, and matching failed for a day. Since then `migrate` compares
the database with the models after migrating and fails if a table or column is missing
(`core/schema.py`), and so does the test suite.

Tests: `test_the_schema_matches_the_models`, `test_a_missing_column_is_found`
(`integration/test_database.py`).

**5. Raw records are kept as delivered; everything else can be rebuilt from them.** A
normaliser may be improved at any time. When it reads stored records differently, say so,
and the worker reads them all again by itself:

| What changed | What to raise | Effect |
|---|---|---|
| a normaliser's reading of its records | the feed's entry in `NORMALIZER_VERSIONS` (`normalize/runner.py`) | all its raw records are normalised again |
| how software names are resolved | `IDENTITY_VERSION` (`identity/resolve.py`) | `product_name` is rebuilt before the next matching |
| what a connector keeps of a record | a marker in its cursor (`MsrcUpdates.FORMAT`, `SecurityNews.READER`) | the connector reads again what the source still shows |

In all three cases the findings this brings are corrections, not news (rule 9).

Tests: `test_matchings_while_all_records_are_normalised_again_bring_no_news`
(`integration/test_mail.py`), `test_newly_identified_software_is_no_news`
(`integration/test_identity_resolution.py`),
`test_articles_read_by_an_earlier_version_are_read_once_more` (`integration/test_news.py`).

## Feeds

**6. A feed is untrusted input.**

- HTTPS only, and only to the hosts the connector declares in `allowed_hosts`, redirects
  included. A new host is a deliberate change: it also needs a rule in the perimeter firewall
  ([DEPLOYMENT.md, "Firewall requirements"](../../DEPLOYMENT.md#firewall-requirements)).
- Every response has a size limit, applied after decompression. Archives are read through
  `sources/zips.py`, XML through `defusedxml`.
- Credentials belong to one host and never follow a redirect.
- A record that cannot be used is a `RecordProblem` (it goes to `ingest_error`); a feed that
  does not look like itself is a `FeedFormatError`, and the run fails without storing
  anything. Do not store what you could not check.
- What a feed delivers is parsed on `worker`, which has no way out. A task that parses goes
  on a queue of `worker`, a task that needs the network on a queue of `worker-egress`.

Tests: `test_only_https_to_allowed_hosts`, `test_redirect_to_another_host_is_refused`,
`test_size_cap_applies_after_decompression`,
`test_credentials_stay_with_their_host_across_redirects` (`unit/test_feed_client.py`),
`unit/test_zips.py`, `test_entries_become_records_and_bad_ones_are_quarantined`
(`unit/test_kev.py`).

**7. A connector fetches; the runner stores.** `fetch()` yields records and updates the
cursor in its context. It never writes to the database and never commits. The runner saves
the cursor only after everything was stored, so a failed run starts again from the same
place, and a record that arrives twice is stored once.

Tests: `test_records_are_stored_once_and_updated_on_change`,
`test_a_failed_run_keeps_the_cursor`, `test_one_run_per_source_at_a_time`
(`integration/test_ingestion.py`), `integration/test_interrupted_runs.py`.

**8. A site that is read is read politely.** The news connector fetches pages of sites that
did not ask for it: it respects their `robots.txt`, waits between requests, names itself in
the `User-Agent`, reads an article once and keeps none of its text. It does not pass a
consent or sign-in page.

Tests: `test_articles_are_read_once_politely_and_clustered_into_the_board`,
`test_a_consent_page_is_not_taken_for_the_article` (`integration/test_news.py`).

## Findings

**9. News is what changed, not what is there.** A `finding_event` is written when a finding
is new, back, or raised by news about its vulnerability. It is not written for what a first
matching finds, for what a feed's first load brings, for what an improved normaliser
corrects, or for software somebody just added by hand. Otherwise one update would mail
thousands of findings.

Tests: `test_news_is_what_changed_since_the_baseline`,
`test_a_feeds_first_load_raises_without_news` (`integration/test_mail.py`),
`test_findings_a_feed_brings_with_its_first_data_are_baseline`
(`integration/test_matching.py`).

**10. A matching writes only what it decides.** Triage belongs to the people of the site: a
matching does not change a finding's status, reason or reviewer, and it resolves a finding
only with a reason that says why it no longer applies.

Tests: `test_a_matching_writes_only_what_it_decides` (`integration/test_matching.py`),
`test_resolved_findings_are_the_matchers` (`integration/test_triage.py`).

**11. Software is identified, not guessed.** An entry is a product by its canonical name, by
the radar's alias list, or by a rule the site made. Likeness of names is never used, not for
findings and not for suggestions: the site's people rejected suggestions by similar names
(migration 0012). The news board asks the inventory for a story's name as a whole word, for
the same reason.

Tests: `test_software_is_identified_by_its_canonical_name`, `test_rules_map_and_ignore_names`
(`integration/test_identity_resolution.py`).

## People

**12. Nobody gets mail without asking.** A user switches each kind of mail on for
themselves; shared mailboxes are entered by a site's owners or, for the news, by admins. A
subscription counts only while its user is active, has an address and may still see what it
covers. A mail to a shared mailbox of the news names no site.

Tests: `test_nobody_gets_mail_without_asking` (`integration/test_mail.py`),
`test_nobody_is_told_what_was_announced_before_they_asked`,
`test_each_reader_gets_what_is_new_for_them_once` (`integration/test_news_mail.py`).

**13. Text from outside stays text.** Titles, product names and headlines come from feeds.

- In mails, the HTML templates escape everything they print (`notify/report.py`,
  `templates()`), and the templates run in a sandbox. That includes what the wording inserts:
  Jinja2 takes a macro's result for safe markup, so the HTML templates import the wording as
  `words.<language>.html.j2`, the same file read as an HTML template. A value passed to a macro
  of the plain `words.<language>.j2` from an HTML template would not be escaped.
- In the UI, ESLint refuses `dangerouslySetInnerHTML`, assignments to `innerHTML`, `eval` and
  browser storage (`frontend/eslint.config.js`). A link from a feed is shown as a link only
  if it is HTTPS on a host the feed is known for (`normalize/simple.py`, `news_article_row`).
- The Content Security Policy allows no inline script or style. `make security-check` opens
  every page in a browser and fails on a violation.

Tests: `test_titles_from_the_vulnerability_data_are_escaped_in_html`,
`test_what_the_wording_inserts_is_escaped_in_html_too` (`unit/test_mail_words.py`).

## Secrets and dependencies

**14. Secrets come from files and stay out of logs.** A secret is read from the file named
by `RADAR_<NAME>_FILE` (a Docker secret); in production the radar refuses to start with a
secret in a plain variable. A URL that authorises by itself (the Teams webhook, a presigned
download link, a setup link) is a secret too: never log it, never put it into an error
message.

Tests: `test_secrets_are_read_from_files`,
`test_production_refuses_secrets_in_plain_variables` (`unit/test_settings.py`).

**15. Dependencies are pinned and not brand new.** `uv.lock` and `pnpm-lock.yaml` fix every
package; `exclude-newer` (`backend/pyproject.toml`) and `minimumReleaseAge`
(`frontend/pnpm-workspace.yaml`) keep out releases younger than a week; base images are
pinned by tag and digest. A new runtime dependency is a decision, not a convenience.

## The contract with the UI

**16. `openapi.json` and the UI's types are generated, and committed.** After any change of
a route or a schema run `make openapi`. The CI job compares both files with a fresh
generation and fails on a difference.

## Conventions

These are not guarded by tests, and they are how the project is kept.

- **No explaining text in the UI.** A page has a title and its content, no introductory
  paragraph under the title. Where something needs saying, a tooltip or the analyst guide
  says it.
- **German terms.** In German texts a vulnerability (a CVE) is a *Verwundbarkeit*, a weakness
  (a CWE) a *Schwachstelle*.
- **Comments say why.** A constant carries the reason for its value and, where it was
  decided on evidence, the date; a module's docstring says what the module is for. Follow
  that when adding one: [Code map](code_map.md) is built from those docstrings.
- **Generated files stay out of synced folders** ([Setup](setup.md)).

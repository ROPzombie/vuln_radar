# Known gaps

What the project does not have yet, so that nobody looks for it. The plan's own list of
phases, with what is done and what is open, is in [PLAN.md](../PLAN.md), "Delivery phases".

## Features that are planned and not built

| Gap | Note |
|---|---|
| CSAF providers of the BSI aggregator | BSI's own WID advisories are in; the other providers are not |
| CycloneDX and SPDX | software comes from Rapid7, by hand, or from a CSV list; an SBOM cannot be imported, and with it OSV's data for open-source packages is not used |
| VEX export | findings can be exported as CSV only |
| a rules editor | a site has mapping rules and a noise filter; rules for priorities are code |
| API tokens for scripted uploads | every call needs a browser session |
| ticket export | none |
| suggestions for unmapped software | none, on purpose so far ([Rules](rules.md), rule 11) |
| Debian advisories | packages of Debian (and of Kali) are not matched: the radar has no advisory data for them, and upstream version ranges would be wrong for a distribution's builds |
| the news board across languages | two headlines belong together by a shared name, not by meaning: a story told without a common name stays unseen. A product whose name is written in lower case (nginx, curl) is taken for an ordinary word and makes no story either. |
| keeping the news | nothing deletes `news_article` and its raw records: about 2 KB an article, 30 MB a year (measured 2026-12-03). The board shows four weeks at most; a retention would have to keep the thirty days of headlines the stories are read from (`BACKGROUND` in `news/stories.py`) |
| stories over a long period | the board asks the inventory for the names of the newest stories, 200 at most (`MAX_NAMES` in `news/board.py`): past that, the oldest stories of the period are not shown |
| Rapid7's checks per platform | a finding knows whether any Rapid7 check names its CVE (`Finding.rapid7_checks`), not whether one covers its platform: a check for a distribution's package hides the same CVE in an application on Windows from "no check yet" and from the admins' list (`api/routes/rapid7_gaps.py`) |
| Teams | the cards are built (`notify/teams.py`); the channel is not in use |
| a product once on the radar's page | the mails put a product's software entries together where the same update settles them (`by_product` in `notify/report.py`); the Radar page lists each entry, 200 at most, so a browser in sixty versions fills sixty lines there. Its entries carry what is per software entry (teams, installations, exposure, triage). |
| a link to exactly a product's findings | such a mail entry links to the findings list with a search for the product's name (`q`), which takes a part of a name and finds more than the entry holds; the findings API has no filter for one vendor and product |

## Process

| Gap | Note |
|---|---|
| no pipeline runs | `.gitlab-ci.yml` defines lint, types, tests, the generated files, the build and the scans; it has not run yet, for want of a runner. The checks run on the development machine ([Releasing](releasing.md)). |
| no built images | the host builds its images from the archive; signed images from a registry are the plan (PLAN.md) |
| no tags, one version number | every release is `0.1.0`; the archive's date tells them apart |
| the documentation is not built into a site | Markdown pages only; no search, no API reference |
| `live` tests for one feed | only CISA KEV has one; the other connectors are checked by hand ([Tests](testing.md)) |

## Things to know about the code

- **The base images' upgrade steps are cached.** A distribution's security fix reaches the
  images only when a base image's pin or the day in `ARG OS_UPDATES` moves
  ([Releasing](releasing.md)).
- **The backend image's update step passes without Debian's index.** `apt-get update` ends
  with warnings and exit code 0 when `deb.debian.org` (HTTP, port 80) does not answer, and the
  image is built without the updates; `apk upgrade` in the other two stops the build.
  `apt-get update -o APT::Update::Error-Mode=any` would stop it too: not set, because a host
  whose firewall lacks the rule would then refuse every update.
- **The feed client keeps cookies.** The `httpx` client that all connectors share stores the
  cookies servers set and sends them again while the worker runs. Nothing depends on it; a
  site that counts articles per cookie would see the news connector as one returning
  visitor.
- **The board's reading of headlines gets better with time.** It tells common terms from
  names by how often the headlines of the last thirty days used them; in the first weeks of
  an installation a stop list stands in.
- **One matching at a time.** A change of vulnerability data matches every site, each by a
  job of its own, one after the other under one lock. With many more sites, or much larger
  ones, that is where the time goes. The memory does not grow with them: a site is matched a
  batch at a time.
- **The worker's jobs share one process.** A matching, a normalisation and the Rapid7 import
  run two at a time in one process and under one memory limit: a job that is killed for lack
  of memory takes the one beside it along (it is queued again). A process per job would
  separate them.
- **Finished jobs are kept.** Nothing deletes the rows of `procrastinate_jobs` and
  `procrastinate_events`: they grow with every job that ran, and a matching is a job per site
  now. Procrastinate can delete finished jobs (`delete_jobs`); the failed ones are the record
  of what was given up, so what to keep, and for how long, needs deciding first.
- **A digest can miss an event by seconds.** The digest takes the events with `at` up to
  the moment it is built. An event is stamped when its batch is written and visible when the
  batch is committed: one stamped before that moment and committed after it is in neither
  this digest nor the next. The window is the writing of one batch, a second or two; until
  the matching wrote in batches it was the writing of a whole site.

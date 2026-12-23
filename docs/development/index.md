# Development

This part is for people who change the radar: fix a connector, add a feed, change how a
finding is decided, add a page. It assumes you know Python and, for the UI, TypeScript and
React, and have never seen this code.

What the radar does for the people who use it is in the
[analyst guide](../analyst-guide.md) (German). How it is installed and run is in
[DEPLOYMENT.md](../../DEPLOYMENT.md). Why it is built the way it is, decision by decision,
is in [PLAN.md](../PLAN.md).

## Reading order for a new developer

Each step builds on the one before. The first five take about two hours and leave you able
to find your way around; after that, read what your task needs.

1. **See it from the outside.** Read "Was der Radar tut" and "Die Seiten" in the
   [analyst guide](../analyst-guide.md), so that site, team, software entry, finding and
   priority mean something to you.
2. **Set up and run the checks**: [Setup](setup.md). You know your environment works
   before you change anything.
3. **Learn the design**: [Architecture](architecture.md). The containers, the path every
   piece of vulnerability data takes, and the tables at each step.
4. **Follow one CVE through the code**: [A CVE, step by step](walkthrough.md). From the
   feed to a finding, a mail and the browser, with every function on the way.
5. **Learn the rules**: [Rules every change keeps](rules.md). What the code guarantees,
   most of it protected by tests.
6. **Find your file**: [Code map](code_map.md) says which package holds what, and where to
   look for a given kind of change.
7. **Do the change** with the matching [recipe](recipes.md), and test it as
   [Tests](testing.md) describes.
8. **Hand it over** as [Releasing](releasing.md) describes: the checks, the archive, the
   update on the host.

## All pages

| Page | What it covers |
|---|---|
| [Setup](setup.md) | The tools, a development database, running api and UI, the checks before every hand-over |
| [Architecture](architecture.md) | The containers and networks, the path of the data, the job queue, the tables, who may see what |
| [A CVE, step by step](walkthrough.md) | One CVE record from the feed to a finding, a P1 mail and the browser, traced through the source |
| [Rules every change keeps](rules.md) | Site separation, migrations, secrets, feeds as untrusted input, mail only for those who ask, and the tests that hold them |
| [Code map](code_map.md) | Every package and module with what it holds; the UI; the scripts; where to look for which change |
| [Recipes](recipes.md) | Adding a feed, a normaliser, a migration, an endpoint, a page, a mail, a setting, a news site |
| [Tests](testing.md) | The test files, the fixtures and scenarios, the fakes, what to test for a change, checking a connector against the real source |
| [Releasing](releasing.md) | The checks, the archive, the update on the host, dependency and base image updates |
| [Documentation](documentation.md) | Which document holds what, and how to keep them current |
| [Known gaps](known_gaps.md) | What the project does not have yet |

# Documentation

The documentation is part of the repository and is changed in the same change as the code it
describes.

## Which document holds what

| For | Document | Written in |
|---|---|---|
| a first look: what the radar is, its status, its design in brief | `README.md` | English |
| the people who run it: installation step by step, every setting, the firewall's hosts, upgrades, recovery, troubleshooting | `DEPLOYMENT.md` | English |
| the people who use it: priorities, pages, triage | `docs/analyst-guide.md` | German |
| the people who change it | `docs/development/` (these pages) | English |
| why it is the way it is: the approved plan, the decisions with their dates and evidence, the delivery phases | `docs/PLAN.md` | English |
| what a module is for and why it works the way it does | the docstring at the top of the module | English |
| the HTTP API | `backend/openapi.json`, generated from `schemas/` and the routes | generated |

When two documents could hold something, the reader decides: what somebody does on the host
goes into DEPLOYMENT.md, what somebody needs to change the code goes here. Say it once and
link to it.

## Keeping it current

- A change that an operator has to act on or will notice is described in the step of
  DEPLOYMENT.md it belongs to, in the same change. A new host goes into the firewall table
  with the date.
- A decision is recorded where it applies, with its date: in the docstring of the module or
  the comment of the constant, and in PLAN.md if it changes the plan ("decided 2026-10-27:
  …"), so that nobody reopens the question without knowing why it was closed.
- These pages name functions, files and tests. When one is renamed, search these pages for
  the old name.
- The German guide uses *Verwundbarkeit* for a vulnerability and *Schwachstelle* for a
  weakness, and the UI's own English words for what is on the screen.

## Writing a page

- Write for somebody who knows the craft and not this code. Say what a thing is for before
  how it works.
- Name the file and the function. "The runner saves the cursor" helps less than
  "`run_connector()` in `sources/runner.py` saves the cursor".
- A rule comes with its reason, and with the test that holds it if there is one.
- One page, one question. A page that grows a second subject becomes two pages, and
  `index.md` gets a line.
- Paths in the development pages are relative to `backend/src/bgk_vuln_radar/` unless they
  start with another folder.

## Reading it

The pages are Markdown and read as they are, in an editor or in the web interface of the Git
server. They are not built into a site yet ([Known gaps](known_gaps.md)); they are written
so that Sphinx with MyST can build them as pyR7ivm's are built, with relative links and one
`index.md` per folder.

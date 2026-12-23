# Releasing

There is no registry and no pipeline between the development machine and the host yet: a
release is an archive of the repository that the host builds its images from. What reaches
the host is what was checked on the development machine, so the checks are the release
process.

## Before every hand-over

| Step | Command | Needed when |
|---|---|---|
| 1 | `make check` | always |
| 2 | `make smoke` | always: anything that ships |
| 3 | `make security-check` | the API, the UI's headers or pages, nginx or TLS changed |
| 4 | `make audit` | dependencies or base images changed, and once a month anyway |
| 5 | a run against the real source | a connector is new or changed ([Tests](testing.md)) |
| 6 | a look at the page in a browser | the UI changed: `scripts/smoke-stack.sh --keep` leaves the stack running on port 8444 |

`make smoke` (`scripts/smoke-stack.sh`) builds the archive, unpacks it into a temporary
folder with a throwaway `.env`, random secrets and a self-signed certificate, builds the
images, starts the stack the way the update script does, checks proxy, API, schema and that
no container keeps restarting, and removes everything. It refuses to run next to a real
radar stack, whose container names it would take.

`make security-check` (`scripts/security-check.sh`) starts the same stack, signs a scan
account in, runs ZAP's baseline scan and its API scan from `backend/openapi.json`, opens
every page in a headless Chromium, and lists the TLS versions and ciphers. Rules that are
not findings here are in `scripts/security-check/zap.conf`, each with its reason. It needs
Docker (the ZAP image, 2 GB, pulled once), `uv`, the UI's `node_modules` and a Chromium
(`CHROMIUM=/path` if it is not `/usr/bin/chromium`).

`make audit` runs three parts, each whatever the others find: `pip-audit` on the locked
Python dependencies, `pnpm audit` on the UI's, and Trivy on the three images that
`make smoke` built (`scripts/scan-images.sh`). A fixable HIGH or CRITICAL finding fails it.

## Documentation is part of the change

Before the hand-over, in the same change:

- what an operator has to do or know: [DEPLOYMENT.md](../../DEPLOYMENT.md), in the step it
  belongs to (a new setting, a new host for the firewall, a check after the update);
- what a user sees differently: the [analyst guide](../analyst-guide.md);
- what a developer has to know: these pages, and the docstring of the module.

## The archive and the update

```sh
bash scripts/make-release.sh /some/folder/outside/the/repository
```

writes `bgk-vuln-radar-<version>-<date>-<time>.tar.gz` and its checksum. It holds the
software from a fixed list of paths: never `.env`, secrets or certificates. Its `RELEASE`
file names the version and the commit.

On the host, the archive is unpacked next to the installation and
`scripts/install-update.sh` does the rest
([DEPLOYMENT.md, "Upgrades without git"](../../DEPLOYMENT.md#upgrades-without-git)): a backup
of the database and the configuration, building the images while the old version
runs, switching, starting (the migrations run first), and watching that nothing keeps
failing. If anything fails before the switch, nothing has changed.

Two things follow from that for a change:

- **The host builds the images itself.** A build step that needs a new host on the network
  (a package index, a registry) needs a firewall rule there first.
- **Migrations run on real data.** A migration that rewrites a large table takes the time it
  takes while the radar is down; say so in DEPLOYMENT.md. A column added to a table with rows
  needs a server default or must be nullable.

## Updating dependencies and base images

`make audit` says when something has a known vulnerability with a fix.

**Python:** move `exclude-newer` in `backend/pyproject.toml` forward (keep it a week in the
past), then `uv lock --upgrade-package <name>` for one package or `uv lock --upgrade` for
all. **UI:** `pnpm update` within `minimumReleaseAge` (`frontend/pnpm-workspace.yaml`); the
real `node_modules` folder has to be in place for it ([Setup](setup.md)).

**Base images** are pinned by tag and digest in `backend/Dockerfile`, `frontend/Dockerfile`,
`db/Dockerfile` (PostgreSQL) and `.gitlab-ci.yml`; move all places together.

- Look the tags and digests up on Docker Hub's website or its web API. The registry itself
  allows very few anonymous lookups and pulls per hour; pull each new image once, by digest.
- The `apt-get upgrade` and `apk upgrade` steps in the three Dockerfiles are cached layers:
  they run again only when the base image's digest changes or the day in the `ARG OS_UPDATES`
  above them moves. A finding in a distribution's package is cured by moving the pin where
  the base image has a newer build, and by moving the day (in all three Dockerfiles) where it
  has none; rebuilding alone changes nothing, here or on the host.
- `apk upgrade` stops the build when Alpine's index does not answer; `apt-get update` only
  warns, and the backend image is then built without Debian's updates
  ([Known gaps](known_gaps.md)).
- nginx comes with the official `nginx` image, stable branch, and moves with that pin only.
  `frontend/Dockerfile` and `frontend/nginx.conf` make it run without root.
- PostgreSQL comes with the official image, and moves with that pin only; `db/Dockerfile`
  adds Alpine's updates and nothing else (the official image is rebuilt rarely, and lacked
  fixes Alpine had in November and December 2026). A new minor version: read its release
  notes for what to do after the update (a `REINDEX` for some kinds of index), and try it on
  a copy: create a database with the old image, start it with the new one, as user 70.
- A finding that cannot be fixed yet, and is not reachable here, can be accepted with a
  reason and a last day in `scripts/scan-images.sh` (`ACCEPTED`). That is the decision of
  whoever is responsible for the radar, not of whoever writes the change.

After any of these: `make check`, `make smoke`, `make security-check`, `make audit`.

## Versions

The version is `__version__` in `backend/src/bgk_vuln_radar/__init__.py` (and `version` in
`frontend/package.json`), `0.1.0` since the start; the archive's name carries the date and
time, which is what tells releases apart for now. Releases are not tagged in Git yet
([Known gaps](known_gaps.md)).

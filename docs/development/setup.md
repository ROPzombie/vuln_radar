# Setup

## What you need

| Tool | Version | For |
|---|---|---|
| Python with [uv](https://docs.astral.sh/uv/) | 3.14 | the backend, its tests |
| Node with pnpm (`corepack enable`) | Node 24, pnpm 12 | the UI, its tests and build |
| PostgreSQL binaries | 18 | the tests and a development database (`scripts/dev-db.sh` starts one without Docker) |
| Docker with Compose | recent | `make smoke`, `make security-check`, `make audit` |
| Chromium | any | the browser part of `make security-check` |

`backend/uv.lock` and `frontend/pnpm-lock.yaml` fix every dependency. `backend/vendor/` holds
the wheel of pyR7ivm, the in-house Rapid7 client, which is not on PyPI
(`backend/vendor/README.md`).

## Keep generated files out of synced folders

If the checkout lives in a folder that a sync client watches (Nextcloud), keep what the tools
generate somewhere local: the virtual environment, `node_modules`, the caches and the
development database. Otherwise the client uploads tens of thousands of files, and locks them
while it does.

```sh
export UV_PROJECT_ENVIRONMENT=~/.local/share/radar/venv   # the backend's virtual environment
export PYTHONPYCACHEPREFIX=~/.cache/radar/pycache         # no __pycache__ in the source tree
export RUFF_CACHE_DIR=~/.cache/radar/ruff MYPY_CACHE_DIR=~/.cache/radar/mypy
export RADAR_DEVDB_DIR=~/.local/share/radar/devdb         # the development database
```

`node_modules` cannot be moved by a setting: install, move the folder and leave a symbolic
link (`mv frontend/node_modules ~/.local/share/radar/ && ln -s ~/.local/share/radar/node_modules
frontend/node_modules`). `pnpm add` and `pnpm update` need the real folder back while they run.

`python -I` ignores `PYTHONPYCACHEPREFIX`: a script run that way which imports the package
writes `__pycache__` into `backend/src`. Add `-B`.

## Install and check

```sh
(cd backend && uv sync --locked --all-extras)
(cd frontend && pnpm install --frozen-lockfile)

sh scripts/dev-db.sh start                               # PostgreSQL on 127.0.0.1:55432
export TEST_DATABASE_URL="$(sh scripts/dev-db.sh url)"   # the tests create their own databases
make check
```

`make check` is what every change has to pass:

| Part | What it runs |
|---|---|
| `make backend-check` | `ruff format --check`, `ruff check`, `mypy` (strict), `pytest -W error::DeprecationWarning` |
| `make frontend-check` | `eslint`, `tsc`, `vitest`, the production build |

Without `TEST_DATABASE_URL` the tests that need a database are skipped, which is most of the
integration tests: a green run without it says little. The UI's tests and linter do not
type-check; `tsc` and the build do, so run the whole of `make check`, not only the tests.

`make fmt` formats the backend. The UI has no formatter: keep to the style of the file you
change.

## Run it

```sh
sh scripts/dev-db.sh createdb radar_dev                  # once
export RADAR_ENVIRONMENT=development RADAR_HOST_ORIGIN=http://localhost:5173 \
       RADAR_APP_SECRET_KEY=dev-only-0123456789abcdef0123456789abcdef \
       RADAR_DATABASE_URL="$(sh scripts/dev-db.sh url radar_dev)" RADAR_LOG_JSON=false \
       RADAR_FEED_STAGING_DIR=~/.cache/radar/feeds RADAR_RAPID7_STAGING_DIR=~/.cache/radar/rapid7
make api      # migrates, then serves on :8000 (keeps running)
# in a second terminal, with the same exports:
(cd backend && uv run bgk-vuln-radar create-admin --username dev)   # once; open the printed link
make ui       # http://localhost:5173, proxies /api to :8000
```

That gives an empty radar: no vulnerability data, no software. To fill it:

```sh
cd backend
uv run bgk-vuln-radar ingest cisa_kev        # one feed, now, in this process
uv run bgk-vuln-radar worker --queues ingest,notify,maintenance,import,match   # works the queued jobs
uv run bgk-vuln-radar sources                # the health of every feed
```

`ingest` fetches from the real source and stores the raw records; the normalisation it queues,
and the matching after that, run in a worker. One worker with all five queues does in
development what two containers do in production ([Architecture](architecture.md)). `ingest
cvelist` loads every CVE record there is on its first run (a 640 MB archive, and hours of
normalising after it); for a first look, the small feeds are enough.

Software comes from the Rapid7 import (needs an API key) or by hand: **Software → Add
software** in the UI.

## Settings

Every setting is a field of `Settings` in `backend/src/bgk_vuln_radar/core/settings.py`, read
from the environment variable `RADAR_<NAME>`. In production the variables come from
`docker-compose.yml`, which fills them from `.env`; secrets come from files
(`RADAR_<NAME>_FILE`), never from plain variables ([Rules](rules.md)). `.env.example` lists
what an installation sets, with comments.

## Toolchain notes

- TypeScript stays on 5.9 until typescript-eslint and openapi-typescript support TypeScript 7
  (the native compiler has no JavaScript API yet).
- `exclude-newer` in `backend/pyproject.toml` and `minimumReleaseAge` in
  `frontend/pnpm-workspace.yaml` hold back releases younger than a week; move the date forward
  when updating dependencies ([Releasing](releasing.md)).

## The other checks

They need Docker and are what a hand-over adds to `make check`; [Releasing](releasing.md) says
when each is due.

| Command | What it does | Takes |
|---|---|---|
| `make smoke` | builds the release archive, the images and a throwaway stack from it, as the host does | 2 minutes with a warm build cache, 5 without |
| `make security-check` | the same stack, then ZAP's scans, a browser over every page for CSP violations, the TLS settings | about 10 minutes |
| `make audit` | known vulnerabilities in the locked dependencies and in the images `make smoke` built | 2 minutes |

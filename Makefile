# Development tasks. `make check` runs what CI runs (except the scans).
# The db tests need TEST_DATABASE_URL, e.g. from `make dev-db`.

UV ?= uv
PNPM ?= pnpm

.PHONY: help check backend-check frontend-check fmt openapi dev-db dev-db-stop api ui

help:
	@echo "make check          lint, types and tests for backend and UI"
	@echo "make fmt            format the backend"
	@echo "make openapi        regenerate backend/openapi.json and the UI's API types"
	@echo "make dev-db         start a local PostgreSQL 18 (scripts/dev-db.sh)"
	@echo "make api / make ui  run the api on :8000 and the UI dev server on :5173"

check: backend-check frontend-check

backend-check:
	cd backend && $(UV) run ruff format --check src tests
	cd backend && $(UV) run ruff check src tests
	cd backend && $(UV) run mypy
	cd backend && $(UV) run pytest -W error::DeprecationWarning

frontend-check:
	cd frontend && $(PNPM) install --frozen-lockfile
	cd frontend && $(PNPM) run typecheck
	cd frontend && $(PNPM) run lint
	cd frontend && $(PNPM) run test
	cd frontend && $(PNPM) run build

fmt:
	cd backend && $(UV) run ruff format src tests && $(UV) run ruff check --fix src tests

openapi:
	cd backend && $(UV) run bgk-vuln-radar openapi > openapi.json
	cd frontend && $(PNPM) run gen:api

dev-db:
	sh scripts/dev-db.sh start
	@echo "export TEST_DATABASE_URL=$$(sh scripts/dev-db.sh url)"

dev-db-stop:
	sh scripts/dev-db.sh stop

# Development settings: see README.md, "Development".
api:
	cd backend && $(UV) run bgk-vuln-radar migrate && $(UV) run bgk-vuln-radar api --host 127.0.0.1 --port 8000

ui:
	cd frontend && $(PNPM) run dev

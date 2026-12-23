# Development tasks. `make check` runs what CI runs (except the scans); `make audit`
# looks the locked dependencies up in the advisory databases (needs the internet);
# `make smoke` builds and starts the stack once, as a release does on the host.
# The db tests need TEST_DATABASE_URL, e.g. from `make dev-db`.

UV ?= uv
PNPM ?= pnpm

.PHONY: help check backend-check frontend-check audit audit-python audit-frontend scan-images smoke security-check fmt openapi dev-db dev-db-stop api ui

help:
	@echo "make check          lint, types and tests for backend and UI"
	@echo "make audit          known vulnerabilities in the locked dependencies and in the built images (run before a release)"
	@echo "make smoke          build and start the whole stack once from a release archive, as the host does (Docker)"
	@echo "make security-check ZAP scans, a browser run for CSP violations and the TLS settings, on a throwaway stack"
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

# What the images ship fails the build; the development tooling (tests, build) is reported only.
# pyR7ivm is the in-house wheel under backend/vendor: no advisory database knows it.
# The images' OS packages too (scripts/scan-images.sh; needs the images of `make smoke`).
# All three parts run, whatever the others find: a finding in an image must not hide one in a
# dependency (2026-11-26: the image scan failed first and the dependency audits never ran).
audit:
	@failed=""; \
	$(MAKE) --no-print-directory audit-python || failed="$$failed python"; \
	$(MAKE) --no-print-directory audit-frontend || failed="$$failed frontend"; \
	$(MAKE) --no-print-directory scan-images || failed="$$failed images"; \
	[ -z "$$failed" ] || { echo "audit: findings in:$$failed" >&2; exit 1; }; \
	echo "audit: nothing to fix"

audit-python:
	cd backend && $(UV) export --frozen --no-dev --no-hashes --no-emit-project | grep -v pyr7ivm > /tmp/radar-audit-prod.txt \
		&& $(UV) tool run pip-audit -r /tmp/radar-audit-prod.txt --no-deps --progress-spinner off
	cd backend && $(UV) export --frozen --all-extras --no-hashes --no-emit-project | grep -v pyr7ivm > /tmp/radar-audit-dev.txt \
		&& ($(UV) tool run pip-audit -r /tmp/radar-audit-dev.txt --no-deps --progress-spinner off || echo "(development tooling only)")

audit-frontend:
	cd frontend && $(PNPM) audit --prod --audit-level moderate
	-cd frontend && $(PNPM) audit --audit-level moderate

scan-images:
	bash scripts/scan-images.sh

# What the images and the compose file do on the host, in a throwaway stack here;
# scripts/smoke-stack.sh. Needs Docker and access to the registries.
smoke:
	bash scripts/smoke-stack.sh

# The release against a throwaway stack: ZAP baseline and API scan as a signed-in admin, a Chromium over
# the UI's pages for CSP violations, the TLS settings; scripts/security-check.sh. Needs Docker, uv, Chromium.
security-check:
	UV="$(UV)" PNPM="$(PNPM)" bash scripts/security-check.sh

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

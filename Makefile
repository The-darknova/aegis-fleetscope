.PHONY: help certs-dev dev-up dev-down migrate codegen lint test e2e check

COMPOSE := docker compose -f deploy/compose/docker-compose.yml
MIGRATOR_DATABASE_URL ?= postgres://aegis_migrator:aegis_migrator_dev@127.0.0.1:5432/aegis_fleetscope
DATABASE_URL ?= postgres://aegis_app:aegis_app_dev@127.0.0.1:5432/aegis_fleetscope

help: ## Show available targets
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

certs-dev: ## Generate local dev CA, mTLS certificates, and Ed25519 keys
	@./deploy/scripts/gen-dev-certs.sh

dev-up: certs-dev ## Start local dev stack, wait for health, and run migrations
	@$(COMPOSE) up -d --wait postgres nats
	@$(MAKE) migrate

dev-down: ## Stop local dev stack
	@$(COMPOSE) --profile edge --profile full --profile oidc --profile e2e down

migrate: ## Apply SQLx database migrations under aegis_migrator
	@if ls packages/database/migrations/*.sql >/dev/null 2>&1; then \
		if command -v sqlx >/dev/null 2>&1; then \
			DATABASE_URL="$(MIGRATOR_DATABASE_URL)" sqlx migrate run --source packages/database/migrations; \
		else \
			MIGRATOR_DATABASE_URL="$(MIGRATOR_DATABASE_URL)" cargo run -p aegis-backend -- migrate; \
		fi; \
	else \
		echo "[Phase 1 pending] No SQL migrations in packages/database/migrations yet."; \
	fi

codegen: ## Export OpenAPI 3.1 spec and regenerate TypeScript client
	@mkdir -p packages/openapi
	@SQLX_OFFLINE=true cargo run --quiet -p aegis-backend -- export-openapi --out packages/openapi/openapi.json
	@pnpm --dir packages/api-client codegen

lint: ## Run linters, formatting checks, and typechecks
	@if [ -f Cargo.toml ]; then \
		cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings; \
	else \
		echo "[spec-only baseline] No Cargo.toml yet (Phase 1)."; \
	fi
	@if [ -f packages/api-client/package.json ]; then \
		pnpm --dir packages/api-client typecheck; \
	fi
	@if [ -f apps/dashboard/package.json ]; then \
		pnpm --dir apps/dashboard lint && pnpm --dir apps/dashboard typecheck; \
	else \
		echo "[spec-only baseline] No apps/dashboard/package.json yet (Phase 7)."; \
	fi

test: ## Run unit and integration test suites
	@if [ -f Cargo.toml ]; then \
		cargo test --workspace; \
	else \
		echo "[spec-only baseline] No Cargo.toml yet (Phase 1)."; \
	fi
	@if [ -f apps/dashboard/package.json ]; then \
		pnpm --dir apps/dashboard test; \
	else \
		echo "[spec-only baseline] No apps/dashboard/package.json yet (Phase 7)."; \
	fi

e2e: ## Run end-to-end verification suite (wired in Phase 7)
	@echo "[Phase 7 pending] E2E verification suite not yet wired."

check: lint test ## Run full verification quality gate
	@echo "Quality gate passed."

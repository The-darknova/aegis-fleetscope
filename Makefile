.PHONY: help certs-dev dev-up dev-down migrate codegen lint test e2e check

help: ## Show available targets
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

certs-dev: ## Generate local dev CA and mTLS certificates (wired in Phase 1)
	@echo "[Phase 1 pending] dev CA/mTLS certificate generator not yet wired."

dev-up: ## Start local dev stack with migrations and seed data (wired in Phase 1)
	@echo "[Phase 1 pending] local Docker Compose harness not yet wired."

dev-down: ## Stop local dev stack (wired in Phase 1)
	@echo "[Phase 1 pending] local Docker Compose harness not yet wired."

migrate: ## Apply SQLx database migrations (wired in Phase 1)
	@echo "[Phase 1 pending] SQLx migrations not yet wired."

codegen: ## Export OpenAPI 3.1 spec and regenerate TypeScript client (wired in Phase 5)
	@echo "[Phase 5 pending] OpenAPI/TypeScript codegen not yet wired."

lint: ## Run linters, formatting checks, and typechecks
	@if [ -f Cargo.toml ]; then \
		cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings; \
	else \
		echo "[spec-only baseline] No Cargo.toml yet (Phase 1)."; \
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

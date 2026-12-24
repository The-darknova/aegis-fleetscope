# Rule 04: Testing & Verification Gate

No task or roadmap phase is complete until real end-to-end verification passes.

## Verification Pyramid

1. **Unit Tests (Fast, Deterministic)**:
   - Rust: parsers (OpenSCAP XML/ARF, Trivy JSON), drift calculation, Ed25519 signing/verification, CSR validation, RBAC policy logic, validator rules.
   - Dashboard: Vitest + React Testing Library for key interactive components and form validation.
2. **Integration Tests (`testcontainers-rs`)**:
   - Spin up real PostgreSQL 16 + TimescaleDB and real NATS JetStream containers.
   - Do **not** mock PostgreSQL, TimescaleDB, or NATS in integration tests.
   - Mandatory RLS isolation test suite: prove that a `TenantContext` for Org A can never SELECT, INSERT, UPDATE, or DELETE Org B rows on any tenant-scoped table.
   - Mandatory mTLS negative tests: expired cert, revoked cert, missing cert on `ControlStream`, mismatched `org_id` claim in payload must all fail closed.
3. **Local Full-Stack E2E (`make dev-up`)**:
   - Verify Agent -> Enroll (CSR) -> mTLS `ControlStream` -> Scan -> NATS JetStream -> TimescaleDB -> REST/SSE API -> Dashboard renders real data.
   - Verify Remediation request -> dry-run -> human approval -> Ed25519 sign -> Agent verify & execute -> `audit_logs` entry.
4. **Playwright E2E (`apps/dashboard`)**:
   - Critical user flows: login (local), org switch/RBAC denial, agent enrollment token creation, fleet inventory table, scan trigger + live SSE update, findings drill-down, remediation approval workflow.

## Mandatory Quality Gate Commands

Before reporting completion or committing any code:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo audit                                         # CI + security phases
pnpm --dir apps/dashboard lint
pnpm --dir apps/dashboard typecheck
pnpm --dir apps/dashboard test
make codegen && git diff --exit-code packages/openapi packages/api-client  # Phase 5+
```

## Non-Negotiable Rules

- Never delete or weaken failing tests to make CI green.
- Never use `#[ignore]` without a clear tracking comment and justification.
- Never claim a phase is complete if any command in its Exit Gate failed or was skipped.
- Keep test output clean; pipe verbose logs to scratch files when debugging.

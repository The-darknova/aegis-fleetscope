# Aegis FleetScope v3.0 - Agent Instructions

Aegis FleetScope is an open-source, multi-tenant, cloud-native compliance and security platform wrapping industry-standard scanners (OpenSCAP for Linux host compliance and Trivy for container/Kubernetes scanning) with Rust orchestration, NATS JetStream ingestion, PostgreSQL + TimescaleDB storage, human-approved signed remediation, and a Next.js 16 dashboard.

This file is the **single cross-tool source of truth** for Antigravity/Gemini, Claude Code, and Codex. Tool-specific bridges (`GEMINI.md`, `CLAUDE.md`) stay thin and must not duplicate rules from this file.

> **Current Status**: v3.0 Phases 1 through 7 complete (verified with unit/integration tests, OpenAPI/TS codegen, `cargo audit`, Trivy scans, and sandboxed Playwright E2E). Legacy v2 (FastAPI + Go + Vite) is archived at git tag `legacy-v2`. See [docs/ROADMAP.md](./docs/ROADMAP.md) for completion history.

## Tech Stack (Locked Decisions)

- **Backend (`apps/backend`)**: Rust (Axum REST + SSE, Tonic gRPC, Tokio, SQLx, `async-nats`, `rustls`, `utoipa`, `validator`)
- **Agent (`apps/agent`)**: Rust (Tokio Actor pattern, Tonic mTLS client, `rustls`, wraps `oscap` and `trivy` without shells)
- **Dashboard (`apps/dashboard`)**: Next.js 16 (App Router, React 19, TypeScript, Tailwind CSS, shadcn/ui, TanStack Query, Zod)
- **Data & Messaging**: PostgreSQL 16 + TimescaleDB (with Row-Level Security), NATS JetStream
- **Edge Proxy**: Nginx (TLS 1.3 termination, REST/SSE/UI routing)
- **Tooling**: Cargo workspace + `pnpm` (never `npm` or `yarn`) + `Makefile` (no Nx/Lerna)

## Planned Monorepo Map

| Path | Purpose |
| :--- | :--- |
| `apps/backend/` | Rust backend service (Axum REST/SSE + Tonic mTLS gRPC + NATS JetStream workers) |
| `apps/agent/` | Rust endpoint daemon (mTLS actor runtime, OpenSCAP/Trivy runners, signed remediation executor) |
| `apps/dashboard/` | Next.js 16 web UI (App Router, React 19, TanStack Query, SSE live streams) |
| `packages/shared-proto/` | Protobuf contracts (`proto/aegis/v1/agent.proto`) and `tonic-build` crate |
| `packages/database/` | SQLx migrations, RLS policies, TimescaleDB hypertables, and seed scripts |
| `packages/openapi/` | Generated OpenAPI 3.1 contract (`openapi.json`) exported from Rust `utoipa` |
| `packages/api-client/` | Generated TypeScript client and TanStack Query hooks from `openapi.json` |
| `deploy/` | Local Docker Compose harness, dev CA script, Nginx TLS config, and Helm charts |
| `docs/` | Engineering spec, architecture, data model, contracts, security model, roadmap, and ADRs |
| `.agents/` | Enforceable agent rules (`.agents/rules/`) and phase execution skill (`.agents/skills/`) |

## Mandatory Guardrails (Anti-Drift & Quality)

These rules exist specifically to prevent the failure modes of v2:

1. **Zero Spec-vs-Code Drift**: If you change architecture, database schemas, gRPC/REST contracts, NATS subjects, or security controls, update the matching `docs/` file and record an ADR in `docs/adr/` in the same commit/PR.
2. **Zero Freelancing**: Follow [docs/ROADMAP.md](./docs/ROADMAP.md) strictly phase by phase. Do not invent unrequested frameworks, alternate directory trees, Nx/Lerna configs, or speculative abstractions.
3. **Local E2E First**: `make dev-up` must always bring up the full local stack (PostgreSQL/TimescaleDB, NATS JetStream, auto-generated dev CA/mTLS certs, migrations, seed data) with zero manual steps.
4. **Contract-First Only**:
   - Agent <-> Backend uses `packages/shared-proto`.
   - Backend <-> Dashboard uses `utoipa` -> `packages/openapi/openapi.json` -> `packages/api-client`. Never hand-write API DTOs or fetch wrappers in `apps/dashboard`.
5. **Security & Multi-Tenancy by Default**:
   - Every tenant table enforces `org_id` + PostgreSQL Row-Level Security (RLS) via `TenantContext`.
   - Every agent RPC (except `Enroll`) requires mTLS via `rustls` (TLS 1.3).
   - Never execute shell strings (`sh -c`, `bash -c`) in `apps/agent`.
   - Remediation jobs require human approval, Ed25519 server signature, dry-run support, allowlisted fixers, and append-only `audit_logs`.
6. **Clean Prose & Commits**: Use Conventional Commits (`feat:`, `fix:`, `chore:`, `docs:`, `refactor:`, `test:`). Never use em-dashes in prose, docs, or commit messages; use standard hyphens (`-`) or colons (`:`).
7. **No Secrets in Git**: Never commit `.env`, private keys, certificates, or tokens. Use `.env.example` and generated dev certs under gitignored `deploy/certs/dev/`.

## Commands

```bash
make help         # List all targets
make certs-dev    # Generate local dev CA and mTLS certificates (Phase 1+)
make dev-up       # Start full local stack (Postgres/TimescaleDB, NATS, migrations, seed) (Phase 1+)
make dev-down     # Stop local stack (Phase 1+)
make migrate      # Apply SQLx migrations (Phase 1+)
make codegen      # Export OpenAPI 3.1 spec and regenerate TypeScript API client (Phase 5+)
make lint         # Run cargo fmt/clippy and dashboard lint/typecheck
make test         # Run unit and integration test suites
make e2e          # Run end-to-end verification suite (Phase 7+)
make check        # Run full quality gate (lint + test + drift check)
```

## Deep Reading (Mandatory Before Coding)

Read these in order before modifying or creating code:

1. Rules:
   - [.agents/rules/01-architecture-boundaries.md](./.agents/rules/01-architecture-boundaries.md)
   - [.agents/rules/02-security-and-multitenancy.md](./.agents/rules/02-security-and-multitenancy.md)
   - [.agents/rules/03-contracts-and-anti-drift.md](./.agents/rules/03-contracts-and-anti-drift.md)
   - [.agents/rules/04-testing-and-verification.md](./.agents/rules/04-testing-and-verification.md)
2. Phase execution workflow:
   - [.agents/skills/phase-execution/SKILL.md](./.agents/skills/phase-execution/SKILL.md)
3. Specifications, Operations & Architecture:
   - [docs/INSTALLATION.md](./docs/INSTALLATION.md)
   - [docs/MANAGEMENT.md](./docs/MANAGEMENT.md)
   - [docs/SPEC.md](./docs/SPEC.md)
   - [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)
   - [docs/DATA_MODEL.md](./docs/DATA_MODEL.md)
   - [docs/CONTRACTS.md](./docs/CONTRACTS.md)
   - [docs/SECURITY.md](./docs/SECURITY.md)
   - [docs/ROADMAP.md](./docs/ROADMAP.md)
   - [docs/adr/](./docs/adr/)

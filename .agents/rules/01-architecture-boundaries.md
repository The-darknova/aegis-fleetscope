# Rule 01: Architecture & Module Boundaries

## Allowed Directory Tree

Every file added to the repository must live within this exact structure. Do not invent top-level directories, Nx/Lerna configs, or alternate app layouts without an approved ADR.

```text
aegis-fleetscope/
├── apps/
│   ├── backend/              # Rust: Axum REST + SSE, Tonic gRPC, NATS consumers, PKI/CA
│   ├── agent/                # Rust: Tokio actor daemon, Tonic mTLS client, scanner runners
│   └── dashboard/            # Next.js 16 App Router (React 19, TypeScript, Tailwind, shadcn/ui)
├── packages/
│   ├── shared-proto/         # Protobuf definitions (aegis/v1/agent.proto) + tonic-build crate
│   ├── database/             # SQLx migrations, RLS helpers, TimescaleDB hypertables, seed SQL
│   ├── openapi/              # Generated OpenAPI 3.1 JSON exported from Rust utoipa
│   └── api-client/           # Generated TypeScript client + TanStack Query hooks
├── deploy/
│   ├── compose/              # Local dev docker-compose.yml and .env.example
│   ├── scripts/              # Dev CA/mTLS generator and local bootstrap scripts
│   ├── nginx/                # TLS 1.3 reverse proxy config
│   └── helm/                 # Kubernetes Helm chart (Phase 7+)
├── docs/
│   └── adr/                  # Architecture Decision Records
├── .agents/
│   ├── rules/
│   └── skills/
├── .github/workflows/        # CI/CD workflows (lint, test, contract drift, security, build)
├── Cargo.toml                # Cargo workspace root
├── pnpm-workspace.yaml       # pnpm workspace root (apps/dashboard, packages/api-client)
├── package.json              # Root scripts for pnpm/openapi codegen only (no Nx/Lerna)
└── Makefile                  # Unified task runner
```

## Dependency Direction Rules

1. `packages/shared-proto` has **no** dependency on any app or database package.
2. `packages/database` may depend only on `sqlx`, `uuid`, `chrono`, `serde`, and error crates. It must **not** import Axum, Tonic, or NATS.
3. `apps/backend` may depend on `packages/shared-proto` and `packages/database`.
4. `apps/agent` may depend **only** on `packages/shared-proto`. It must **never** depend on `packages/database`, SQLx, NATS, or backend internals.
5. `packages/api-client` is generated strictly from `packages/openapi/openapi.json`.
6. `apps/dashboard` consumes `packages/api-client` for all backend HTTP calls.

## Explicitly Forbidden Patterns

- **No Nx, Lerna, or Turborepo**: Use Cargo workspace + `pnpm` + `Makefile` only.
- **No `npm` or `yarn`**: Always use `pnpm`.
- **No direct DB writes in Tonic gRPC handlers**: Tonic handlers authenticate mTLS, validate the envelope, and publish to NATS JetStream (`AEGIS_SCANS` / `AEGIS_REMEDIATIONS` / `AEGIS_EVENTS`). Background consumer tasks perform batched SQLx inserts.
- **No shell execution in `apps/agent`**: Never spawn `sh`, `bash`, `/bin/sh`, or string-interpolated commands. Invoke `oscap` and `trivy` directly via `tokio::process::Command` with discrete `.arg(...)` slices.
- **No raw string-interpolated SQL**: All queries must use `sqlx::query!` / `sqlx::query_as!` parameterized macros (or `QueryBuilder` with `.push_bind(...)` strictly for bulk inserts).
- **No hand-written API DTOs or fetch wrappers in `apps/dashboard`**: Every endpoint type must come from `packages/api-client`.
- **No blocking I/O on Tokio worker threads**: Use async I/O or `tokio::task::spawn_blocking` for CPU-bound crypto (Argon2id, CSR signing) and XML parsing.

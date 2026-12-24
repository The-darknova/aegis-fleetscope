# ADR 0001: Rust Control Plane/Agent & Next.js 16 Dashboard

- **Status**: Accepted
- **Date**: 2026-12-24

## Context

Legacy v2 combined a Python FastAPI server, a Go agent, and a Vite React SPA. As requirements expanded to persistent bidirectional streaming, high-throughput telemetry ingestion, strict memory safety, and unified enterprise workflows, maintaining three disparate runtimes with ad-hoc REST polling created excessive complexity and drift.

## Decision

Standardize v3.0 on:
- **Rust** for both `apps/backend` (Axum REST/SSE + Tonic gRPC + Tokio + SQLx) and `apps/agent` (Tokio Actor runtime + Tonic mTLS client).
- **Next.js 16** (App Router, React 19, TypeScript, Tailwind CSS, shadcn/ui) for `apps/dashboard`.
- **PostgreSQL 16 + TimescaleDB** and **NATS JetStream** for storage and decoupled event ingestion.
- **Cargo workspace + `pnpm` + `Makefile`** (explicitly rejecting Nx/Lerna to avoid monorepo tooling bloat).

## Consequences

- Shared `packages/shared-proto` crate and Rust toolchain across backend and agent.
- Low agent idle memory (< 25 MB) and strong compile-time guarantees (`sqlx::query!`, ownership, type safety).
- Higher initial Rust compile times mitigated via Cargo workspace caching and clean crate boundaries.

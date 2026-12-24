# ADR 0004: Contract-First Development (Protobuf + utoipa OpenAPI 3.1)

- **Status**: Accepted
- **Date**: 2026-12-24

## Context

One of the primary failure modes of v2 was schema and API drift between the backend, agent, and dashboard, caused by manually maintaining duplicate types across languages.

## Decision

1. **Agent <-> Backend**: Single Protobuf source (`packages/shared-proto/proto/aegis/v1/agent.proto`) compiled via `tonic-build`.
2. **Backend <-> Dashboard**: Rust `utoipa` annotations on Axum handlers generate `packages/openapi/openapi.json`, which feeds `openapi-typescript` to generate `packages/api-client`.
3. **CI Enforcement**: CI runs `make codegen && git diff --exit-code packages/openapi packages/api-client` and fails on any drift.
4. **Live Updates**: Server-Sent Events (SSE) push lightweight invalidation notifications to TanStack Query instead of heavy polling or duplicating WebSocket state machines.

## Consequences

- Zero hand-written DTOs or fetch wrappers in `apps/dashboard`.
- Breaking API changes surface immediately as TypeScript compile errors during codegen.
- Slightly more upfront discipline adding `#[utoipa::path]` annotations to every new route.

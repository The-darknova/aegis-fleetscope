# Rule 03: Contracts & Anti-Drift Discipline

Contract drift between the agent, backend, database, and dashboard is a build failure.

## 1. Protobuf Contract (`packages/shared-proto`)

1. Source of truth: `packages/shared-proto/proto/aegis/v1/agent.proto`.
2. Code generation runs through `packages/shared-proto/build.rs` using `tonic-build`.
3. Breaking changes require incrementing the proto package version (`aegis.v2`) or preserving wire compatibility (never reuse deleted field numbers; mark removed fields `reserved`).
4. Any proto change must update `docs/CONTRACTS.md` in the same commit.

## 2. REST & SSE Contract (`utoipa` -> OpenAPI 3.1 -> TypeScript)

1. Every Axum REST route MUST carry `#[utoipa::path(...)]` annotations and register its schemas in the central `ApiDoc` struct in `apps/backend`.
2. Running `make codegen` MUST:
   - Export `packages/openapi/openapi.json` deterministically from the Rust binary (e.g., `cargo run -p aegis-backend -- export-openapi > packages/openapi/openapi.json`).
   - Run `openapi-typescript` to regenerate `packages/api-client/src/schema.d.ts` and typed TanStack Query helper wrappers.
3. CI enforces zero drift with:
   ```bash
   make codegen && git diff --exit-code packages/openapi packages/api-client
   ```
4. Never manually edit generated files in `packages/openapi/` or `packages/api-client/src/schema.d.ts`.

## 3. Database Schema & SQLx Offline Cache

1. Every schema change is a new timestamped migration file in `packages/database/migrations/`.
2. Never edit an already-committed migration after its phase is complete; add a forward migration instead.
3. Maintain `.sqlx/` offline query metadata (`cargo sqlx prepare --workspace`) so builds and CI checks work deterministically.
4. Any migration change must update `docs/DATA_MODEL.md` in the same commit.

## 4. NATS JetStream Subjects

1. All stream names, subject templates, durability policies, and payload schemas are defined as shared Rust constants in `apps/backend` and documented in `docs/CONTRACTS.md`.
2. Do not scatter raw subject format strings across handlers or consumers.

## 5. Architecture & Docs Sync

1. Any deviation from `docs/ARCHITECTURE.md`, `docs/SECURITY.md`, or `docs/SPEC.md` requires a new ADR in `docs/adr/NNNN-short-title.md` before or alongside the implementation commit.
2. Check off completed tasks in `docs/ROADMAP.md` only after the phase exit gate passes.

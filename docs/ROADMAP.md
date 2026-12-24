# Aegis FleetScope v3.0 - Execution Roadmap

**Strict Rule**: Execute phases sequentially. Do not skip ahead or mark a phase complete until its **Exit Gate** passes. Follow [.agents/skills/phase-execution/SKILL.md](../.agents/skills/phase-execution/SKILL.md).

---

## Phase 0: Clean Restart, Specs & Agent Foundation (COMPLETE)
- [x] Archive legacy v2 codebase at git tag `legacy-v2`
- [x] Wipe legacy application code and stale docs from `main`
- [x] Create `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.editorconfig`, `.gitignore`, `Makefile`, `README.md`
- [x] Create modular rules in `.agents/rules/` and `.agents/skills/phase-execution/SKILL.md`
- [x] Write `docs/SPEC.md`, `docs/ARCHITECTURE.md`, `docs/DATA_MODEL.md`, `docs/CONTRACTS.md`, `docs/SECURITY.md`, and ADRs `0001`-`0005`

---

## Phase 1: Monorepo, Local Dev Harness, Database & Protobuf (COMPLETE)
**Goal**: Empty compiling Cargo workspace + `pnpm` workspace + 1-command local infra + migrations + Protobuf crate.
- [x] Initialize Cargo workspace (`Cargo.toml`, `rust-toolchain.toml`) with members: `packages/shared-proto`, `packages/database`, `apps/backend`, `apps/agent`
- [x] Initialize `pnpm-workspace.yaml` and root `package.json` (no Nx/Lerna)
- [x] Create `deploy/scripts/gen-dev-certs.sh` generating dev Root CA, server cert, agent test cert, Ed25519 JWT/remediation keys under `deploy/certs/dev/`
- [x] Create `deploy/compose/docker-compose.yml` + `.env.example` (PostgreSQL 16 + TimescaleDB, NATS JetStream, optional `edge` profile with Nginx TLS 1.3)
- [x] Wire `Makefile` targets: `certs-dev`, `dev-up`, `dev-down`, `migrate`
- [x] Implement `packages/database` migrations matching `docs/DATA_MODEL.md` (roles `aegis_migrator`/`aegis_app`, all tables, forced RLS policies, TimescaleDB hypertable + compression policy, append-only `audit_logs` grants)
- [x] Implement `packages/database::with_tenant_tx` helper and `TenantContext` type
- [x] Implement `packages/shared-proto/proto/aegis/v1/agent.proto` and `build.rs` using `tonic-build`
- [x] Add `testcontainers-rs` RLS isolation test proving Org A cannot access Org B rows on any tenant-scoped table

**Exit Gate**: `make dev-up && make migrate && make check` succeeds; RLS isolation test passes against real PostgreSQL + TimescaleDB.

---

## Phase 2: PKI/mTLS, Backend Core & NATS JetStream Ingestion (COMPLETE)
**Goal**: Secure Tonic gRPC server, pluggable CA issuer, and NATS JetStream producer/consumer pipeline.
- [x] Implement `CertificateIssuer` trait (`InternalCaIssuer` + `ExternalPkiIssuer` interface) and SPIFFE SAN parser
- [x] Implement Ed25519 remediation signer with `kid` support
- [x] Programmatically provision JetStream streams (`AEGIS_SCANS`, `AEGIS_REMEDIATIONS`, `AEGIS_CONTROL`, `AEGIS_EVENTS`) on startup
- [x] Implement Tonic `AgentService`: `Enroll` (token hash check + CSR sign), `RenewCertificate` (mTLS), `ControlStream` (mTLS bidirectional stream)
- [x] Enforce TLS 1.3 mTLS via `rustls` and revocation lookup on connect/renew
- [x] Publish incoming `ScanResultChunk` and `RemediationResult` payloads directly to NATS JetStream
- [x] Build background worker task (`worker` mode) consuming `AEGIS_SCANS` and verifying chunk SHA-256 trailers

**Exit Gate**: Integration tests (`testcontainers-rs`) pass for CSR enrollment, mTLS rejection (missing/expired/revoked cert), mismatched cert/payload ID rejection, and chunk publishing -> NATS consumption.

---

## Phase 3: Rust Agent Actor Runtime & Enrollment (COMPLETE)
**Goal**: Lightweight daemon capable of enrolling, maintaining mTLS `ControlStream`, and sending heartbeats/inventory.
- [x] Implement agent config loader (`toml` + env overrides) and `0600` key/cert storage
- [x] Implement local keypair + PKCS#10 CSR generation and `Enroll` client flow
- [x] Implement proactive `RenewCertificate` scheduling at 70% lifetime elapsed
- [x] Implement Tokio Actor architecture: `ControlStream` actor with exponential backoff + jitter, bounded `mpsc` dispatch to worker actors
- [x] Implement periodic `Heartbeat` and `HostInventory` reporting (OS, kernel, arch, capabilities)

**Exit Gate**: Real backend + real agent connect locally via `make dev-up`; agent enrolls, receives cert, opens mTLS stream, heartbeats appear in PostgreSQL, and cert renewal succeeds.

---

## Phase 4: OpenSCAP & Trivy Engines + Drift Scoring (COMPLETE)
**Goal**: Real security scans streaming 64 KB chunks end-to-end into TimescaleDB with compliance scoring and drift detection.
- [x] Implement `OpenScapRunner` (`tokio::process::Command`, discrete `.arg(...)`, zero shell) + XCCDF/ARF XML parser
- [x] Implement `TrivyRunner` (`tokio::process::Command`, discrete `.arg(...)`, zero shell) + Trivy JSON parser (vulnerabilities, secrets, misconfigs)
- [x] Stream outputs in 64 KB chunks with SHA-256 trailer
- [x] Extend backend worker to persist `scan_results`, `compliance_findings`, and `vulnerability_findings` via bulk parameterized SQLx inside `with_tenant_tx`
- [x] Compute `previous_score`, `score_delta`, `drift_state` (`new`, `regressed`, `resolved`, `unchanged`), and emit `AEGIS_EVENTS` notifications

**Exit Gate**: Unit tests pass with real fixture XML/JSON reports; integration test proves chunked scan -> NATS -> TimescaleDB persistence + drift delta across two consecutive scans.

---

## Phase 5: Hybrid Auth, RBAC, REST API, SSE & OpenAPI Codegen (COMPLETE)
**Goal**: Complete authenticated Axum REST + SSE API and automated OpenAPI -> TypeScript client pipeline.
- [x] Implement local auth (Argon2id, EdDSA 15m JWT, rotating hashed refresh tokens with family reuse detection)
- [x] Implement OIDC PKCE flow (`openidconnect` crate) with org role claim mapping
- [x] Implement Axum typed extractors: `AuthSession`, `TenantContext`, `RequireRole<R>`, host-group scope checks
- [x] Implement all REST routes documented in `docs/CONTRACTS.md` with `validator::Validate` and `#[utoipa::path]`
- [x] Implement `/api/v1/events/stream` SSE endpoint backed by org-scoped NATS `AEGIS_EVENTS`
- [x] Implement `export-openapi` backend subcommand and wire `make codegen` to generate `packages/openapi/openapi.json` and `packages/api-client`
- [x] Add GitHub Actions CI workflow enforcing lint, tests, SQLx offline check, and OpenAPI/TS client drift check

**Exit Gate**: `make codegen && git diff --exit-code packages/openapi packages/api-client` passes; auth, RBAC, host-group scope, and SSE tenant-isolation tests pass.

---

## Phase 6: Human-Approved Signed Remediation (COMPLETE)
**Goal**: Safe, auditable, cryptographically signed remediation workflow end-to-end.
- [x] Implement `remediation_requests` creation (`dry_run` supported), rejection, and approval endpoints (enforce `require_two_person_remediation` when enabled)
- [x] Sign canonical remediation payload with Ed25519 + `kid` on approval and persist `audit_logs`
- [x] Dispatch signed `RemediationCommand` over NATS -> Tonic `ControlStream`
- [x] Implement agent verifier (signature, `kid`, `org_id`/`agent_id` match, expiry, persisted nonce replay protection)
- [x] Implement allowlisted executors: `oscap_rule` (`oscap xccdf eval --remediate` validated profile/rule) and `builtin_fixer` registry (zero arbitrary shell)
- [x] Persist `remediation_executions` and emit `remediation.updated` SSE events

**Exit Gate**: Negative security tests prove tampered, expired, replayed, wrong-agent, and unallowlisted commands are rejected; happy-path dry-run + approved apply execute and record append-only audit logs.

---

## Phase 7: Next.js 16 Dashboard, Nginx Edge & Full E2E Gate (COMPLETE)
**Goal**: Production-grade Next.js 16 UI wired exclusively through `packages/api-client` + SSE, behind Nginx TLS 1.3, verified with Playwright.
- [x] Scaffold `apps/dashboard` (Next.js 16 App Router, React 19, TypeScript, Tailwind CSS, shadcn/ui, TanStack Query, Zod, React Hook Form)
- [x] Connect `packages/api-client` and SSE live invalidation hook
- [x] Build views: Login (Local + OIDC), Fleet Overview, Inventory & Host Groups, Compliance & Vulnerability Findings, Remediation Center, Policies & Enrollment Tokens, Org Admin & Audit Logs
- [x] Write `deploy/nginx/nginx.conf` (TLS 1.3, security headers, rate limiting, SSE buffering off) and `deploy/helm/` starter chart
- [x] Write Playwright E2E suite covering login, RBAC enforcement, enrollment token creation, scan trigger + SSE update, findings drill-down, and remediation approval
- [x] Run `cargo audit` and Trivy repository/container scans

**Exit Gate**: `make dev-up && make check && make e2e` passes end-to-end with zero warnings and zero contract drift.

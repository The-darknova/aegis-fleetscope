# Aegis FleetScope v3.0 - Engineering Specification

**Status**: Locked Baseline (Phase 0)  
**Version**: 3.0  
**Supersedes**: Legacy v2 (archived at git tag `legacy-v2`)

---

## 1. Vision & Mission

Aegis FleetScope is an open-source, multi-tenant, cloud-native compliance and security platform covering **Linux hosts, containers, and Kubernetes clusters**.

**Core principle: do not reinvent the scanner.** FleetScope provides the orchestration, secure telemetry ingestion, multi-tenant policy control plane, historical drift analytics, human-approved remediation, and enterprise UI on top of industry-standard assessment engines:

- **OpenSCAP** (`oscap`): XCCDF / OVAL host-level OS compliance benchmarking and profile-scoped remediation.
- **Trivy** (`trivy`): Container image, filesystem, and Kubernetes configuration/vulnerability scanning.

---

## 2. Day-One Core Capabilities

Every capability below is modeled in the database, contracts, security model, and backend boundaries from Phase 1 onward:

1. **Linux Host Compliance**: Scheduled and on-demand OpenSCAP benchmark runs (CIS, STIG, etc.) with rule-level pass/fail/notapplicable tracking.
2. **Container & Kubernetes Scanning**: Trivy vulnerability, secret, and misconfiguration scans producing normalized findings with CVE severity, package, fixed version, and resource coordinates.
3. **Live Fleet Inventory, Drift Detection & Historical Scoring**: Continuous agent heartbeat/inventory, baseline-vs-current compliance score calculation, rule regression/improvement drift events, and time-series retention in TimescaleDB.
4. **Automated Remediation (Human-Approved & Signed)**: Dry-run preview, explicit human approval, Ed25519 server signing, allowlisted execution (`oscap --remediate` or compiled-in Rust fixers, zero arbitrary shell), and immutable append-only audit trail.
5. **Multi-Tenancy & RBAC**: Shared PostgreSQL schema with `org_id` + PostgreSQL Row-Level Security (RLS), 4 fixed org roles (`owner`, `admin`, `operator`, `auditor`), and host-group scoping.

---

## 3. Technology Stack

| Layer | Technology | Rationale |
| :--- | :--- | :--- |
| Backend API & Control Plane | Rust, Axum (REST + SSE), Tonic (gRPC), Tokio | Memory safety, high concurrency, single binary deployment |
| Agent Daemon | Rust, Tokio Actor model, Tonic mTLS client, `rustls` | Minimal footprint (< 25 MB idle RAM), safe process execution |
| Frontend Dashboard | Next.js 16 (App Router), React 19, TypeScript, Tailwind CSS, shadcn/ui | Modern RSC + client interactivity, accessible component system |
| State & Fetching | TanStack Query + SSE (`EventSource`) + Zod + React Hook Form | Typed cache invalidation with lightweight real-time push |
| Relational + Time-Series DB | PostgreSQL 16 + TimescaleDB extension (`sqlx`) | Single operational database with hypertable compression and RLS |
| Message Broker | NATS JetStream (`async-nats`) | Durable, decoupled ingestion and real-time event fan-out |
| Edge Reverse Proxy | Nginx (TLS 1.3) | Edge TLS termination, header hardening, rate limiting, routing |
| Agent <-> Backend Contract | Protobuf (`packages/shared-proto`, `tonic-build`) | Strongly typed bidirectional streaming |
| Backend <-> UI Contract | `utoipa` OpenAPI 3.1 -> `openapi-typescript` (`packages/api-client`) | Zero-drift generated TypeScript client |
| Workspace Tooling | Cargo workspace + `pnpm` + `Makefile` | Simple, fast, zero Nx/Lerna overhead |

---

## 4. Component Specifications

### 4.1 Backend (`apps/backend`)

A modular Rust workspace binary supporting subcommands (`serve`, `worker`, `export-openapi`, `migrate`, `seed`):

- **Axum HTTP Server** (REST + SSE):
  - Versioned routes under `/api/v1/`.
  - `utoipa` annotations generate the authoritative OpenAPI 3.1 document.
  - `validator` enforces request constraints before business logic.
  - Typed extractors enforce authentication, `TenantContext`, org role, and host-group scope.
  - SSE stream at `/api/v1/events/stream` subscribes to org-scoped NATS subjects.
- **Tonic gRPC Server** (Agent Control Plane):
  - Enforces TLS 1.3 mTLS via `rustls` on `RenewCertificate` and `ControlStream`.
  - Allows unauthenticated-mTLS only on `Enroll` (protected by hashed, short-lived, org-scoped enrollment token).
  - Never writes scan payloads directly to PostgreSQL; publishes validated envelopes to NATS JetStream.
- **NATS JetStream Consumer Worker**:
  - Consumes `AEGIS_SCANS` and `AEGIS_REMEDIATIONS` with durable pull consumers and explicit acks.
  - Assembles 64 KB chunks, parses/validates normalized OpenSCAP and Trivy outputs, computes compliance scores and drift diffs against prior scan results, and performs batched parameterized SQLx writes inside `with_tenant_tx`.
  - Publishes lightweight UI notifications to `AEGIS_EVENTS`.
- **Certificate Authority & Signing Service**:
  - Pluggable `CertificateIssuer` trait with two implementations:
    - `InternalCaIssuer` (default): signs agent CSRs using platform root/intermediate CA key.
    - `ExternalPkiIssuer`: delegates to external PKI / `cert-manager` / Vault integration.
  - Ed25519 remediation command signer with key ID (`kid`) rotation support.

### 4.2 Agent (`apps/agent`)

Lightweight static-capable Linux daemon using the Tokio Actor pattern:

- **Enrollment & Identity Actor**:
  - On first boot, generates an ECDSA P-256 (or Ed25519) keypair locally, builds a PKCS#10 CSR, calls `Enroll` with the configured join token, and stores the signed certificate and private key with `0600` permissions.
  - Proactively calls `RenewCertificate` before 30% remaining lifetime.
  - Supports pre-provisioned external PKI certs via config flag (bypasses `Enroll`).
- **Control Stream Actor**:
  - Maintains a persistent bidirectional mTLS `ControlStream` with exponential backoff + jitter.
  - Sends periodic `Heartbeat` and `HostInventory` messages.
  - Dispatches incoming `ScanCommand` and `RemediationCommand` messages via bounded `mpsc` channels to isolated worker actors.
- **Scanner Runner Actors**:
  - `OpenScapRunner`: executes `oscap xccdf eval` via `tokio::process::Command` with discrete `.arg(...)` slices. Never invokes a shell.
  - `TrivyRunner`: executes `trivy fs`, `trivy image`, or `trivy k8s` with `--format json` via discrete args.
  - Streams raw/compressed scan output in **64 KB chunks** (`ScanResultChunk`) with SHA-256 checksum trailer so memory stays bounded.
- **Remediation Executor Actor**:
  - Verifies server Ed25519 signature, expiration timestamp, `agent_id`, `org_id`, and replay-protection nonce before touching the host.
  - Supports `dry_run = true` (preview/check mode).
  - Executes only allowlisted targets: `oscap xccdf eval --remediate` for verified profile/rule IDs or compiled-in Rust fixer modules.

### 4.3 Dashboard (`apps/dashboard`)

Next.js 16 App Router application (React 19, TypeScript, Tailwind CSS, shadcn/ui):

- Uses `packages/api-client` exclusively for typed REST queries/mutations via TanStack Query.
- Subscribes to `/api/v1/events/stream` (SSE) to invalidate TanStack queries and show live scan/remediation progress without heavy polling.
- Core views:
  1. Fleet Overview (score KPIs, drift trend charts, online/offline agents, severity breakdown).
  2. Host & Cluster Inventory (searchable/filterable table, host groups, OS/kernel/cert expiry status).
  3. Compliance & Vulnerability Findings (filter by severity, policy, CVE, drift status, remediation availability).
  4. Remediation Center (request dry-run, review diff/plan, approve/reject, inspect execution output and audit trail).
  5. Policies & Enrollment (manage SCAP/Trivy policies, schedules, generate short-lived enrollment tokens).
  6. Organization Admin (hybrid auth/OIDC config, members, fixed roles, host-group assignments, append-only audit log viewer).

### 4.4 Local Dev Harness (`deploy/compose/`)

`make dev-up` must deliver a working local environment with zero manual configuration:

1. Generate ephemeral dev Root CA, server TLS cert, agent test cert, JWT signing key, and Ed25519 remediation signing key under `deploy/certs/dev/` (gitignored).
2. Boot PostgreSQL 16 + TimescaleDB and NATS JetStream (with healthchecks).
3. Create `aegis_migrator` and non-superuser `aegis_app` DB roles and run all SQLx migrations.
4. Seed a local development organization, owner user, default host group, and sample compliance policies.
5. Support Nginx TLS 1.3 profile (`compose --profile edge`) for testing full edge routing locally.

---

## 5. Non-Functional Requirements

| Metric | Target |
| :--- | :--- |
| Agent idle RAM | < 25 MB RSS |
| Scan stream chunk size | 64 KB |
| External/internal TLS | TLS 1.3 only (no TLS 1.0/1.1/1.2 fallback) |
| Agent cert lifetime (default) | 7 days (auto-renew at 70% elapsed / 30% remaining) |
| Access JWT lifetime | 15 minutes (rotating opaque refresh token) |
| Database query safety | 100% parameterized SQLx + forced PostgreSQL RLS |
| Contract drift tolerance | 0 (CI fails on uncommitted OpenAPI/TS client diff) |
| Audit log mutability | Append-only (app role has `INSERT` + `SELECT` only on `audit_logs`) |

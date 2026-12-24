# Aegis FleetScope

Open-source, multi-tenant, cloud-native compliance and security platform for Linux hosts, containers, and Kubernetes clusters.

**Core principle: do not reinvent the scanner.** Aegis FleetScope provides high-performance orchestration, mTLS telemetry ingestion, drift tracking, human-approved remediation, and visualization on top of OpenSCAP and Trivy.

> **v3.0 Complete**: Phases 1 through 7 of [docs/ROADMAP.md](./docs/ROADMAP.md) are implemented and verified (Rust backend + agent, PostgreSQL/TimescaleDB RLS, NATS JetStream, signed remediation, Next.js 16 dashboard, Nginx TLS 1.3 edge, Helm chart, and sandboxed Playwright E2E). The legacy v2 implementation (FastAPI + Go + Vite) is preserved on git tag `legacy-v2`.

## Quick Start

```bash
cp .env.example .env
make dev-up                                       # Generate dev certs, start PG/TimescaleDB + NATS, apply migrations
AEGIS_ENV=dev cargo run -p aegis-backend -- seed  # Seed dev org, owner, host group, and enrollment token
make help                                         # View all workspace targets
```

See [docs/INSTALLATION.md](./docs/INSTALLATION.md) for local, Docker Compose, Kubernetes (Helm), and Linux agent installation, and [docs/MANAGEMENT.md](./docs/MANAGEMENT.md) for day-2 operations, key rotation, backups, and troubleshooting.

## Architecture Overview

- **Backend (`apps/backend`)**: Rust (Axum REST + SSE, Tonic gRPC, Tokio, SQLx, `async-nats`, `utoipa`)
- **Agent (`apps/agent`)**: Rust (Tokio Actor runtime, Tonic mTLS client, OpenSCAP & Trivy wrappers, signed remediation executor)
- **Dashboard (`apps/dashboard`)**: Next.js 16 (App Router, React 19, TypeScript, Tailwind CSS, shadcn/ui, TanStack Query)
- **Data & Messaging**: PostgreSQL 16 + TimescaleDB (Row-Level Security multi-tenancy) and NATS JetStream
- **Edge Proxy**: Nginx (TLS 1.3 termination)
- **Contracts**: Protobuf (`packages/shared-proto`) for agent <-> backend; `utoipa` OpenAPI 3.1 (`packages/openapi`) -> generated TypeScript client (`packages/api-client`) for backend <-> dashboard

## Documentation

| Document | Contents |
| :--- | :--- |
| [docs/INSTALLATION.md](./docs/INSTALLATION.md) | Installation guide (local dev, Docker Compose, Kubernetes/Helm, Linux agent, config reference) |
| [docs/MANAGEMENT.md](./docs/MANAGEMENT.md) | Day-2 management guide (CLI, RBAC/OIDC, fleet, remediation, key rotation, backups, runbook) |
| [AGENTS.md](./AGENTS.md) | Cross-tool agent operating manual (source of truth) |
| [docs/SPEC.md](./docs/SPEC.md) | Full v3.0 Engineering Specification |
| [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) | System topology, sequence diagrams, and RLS lifecycle |
| [docs/DATA_MODEL.md](./docs/DATA_MODEL.md) | PostgreSQL 16 + TimescaleDB schema, RLS policies, and indexes |
| [docs/CONTRACTS.md](./docs/CONTRACTS.md) | Protobuf, NATS JetStream, REST, and SSE contracts |
| [docs/SECURITY.md](./docs/SECURITY.md) | Threat model, mTLS PKI, hybrid auth, RBAC matrix, and remediation safety |
| [docs/ROADMAP.md](./docs/ROADMAP.md) | Strict 8-phase build plan with exit gates |
| [docs/adr/](./docs/adr/) | Architecture Decision Records |

## Getting Started (For Agents & Contributors)

1. Read [AGENTS.md](./AGENTS.md) and all rules in [.agents/rules/](./.agents/rules/).
2. Follow [docs/INSTALLATION.md](./docs/INSTALLATION.md) to bring up the local environment.
3. Run `make help` to view workspace commands (`make check`, `make codegen`, `make e2e`).

## License

See [LICENSE](./LICENSE).

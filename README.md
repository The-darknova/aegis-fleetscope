# Aegis FleetScope

Open-source, multi-tenant, cloud-native compliance and security platform for Linux hosts, containers, and Kubernetes clusters.

**Core principle: do not reinvent the scanner.** Aegis FleetScope provides high-performance orchestration, mTLS telemetry ingestion, drift tracking, human-approved remediation, and visualization on top of OpenSCAP and Trivy.

> **Clean Restart (v3.0)**: This repository is currently at **Phase 0 (Spec & Architecture Foundation)**. The legacy v2 implementation (FastAPI + Go + Vite) is preserved on git tag `legacy-v2`.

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
2. Follow [.agents/skills/phase-execution/SKILL.md](./.agents/skills/phase-execution/SKILL.md) starting with **Phase 1** in [docs/ROADMAP.md](./docs/ROADMAP.md).
3. Run `make help` to view workspace commands.

## License

See [LICENSE](./LICENSE).

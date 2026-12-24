# Aegis FleetScope v3.0 - Architecture

## 1. System Topology

```mermaid
flowchart LR
  subgraph Fleet["Managed Fleet"]
    Agent["Rust Agent Daemon (OpenSCAP + Trivy)"]
  end

  subgraph Edge["Edge Layer"]
    Nginx["Nginx Reverse Proxy (TLS 1.3)"]
  end

  subgraph ControlPlane["Control Plane (Rust)"]
    Tonic["Tonic gRPC Server (mTLS)"]
    Axum["Axum REST + SSE API"]
    Worker["NATS JetStream Consumer Worker"]
    PKI["CertificateIssuer + Ed25519 Signer"]
  end

  subgraph Infra["Data & Messaging"]
    NATS["NATS JetStream"]
    PG["PostgreSQL 16 + TimescaleDB (RLS)"]
  end

  subgraph UI["Web Client"]
    Browser["Browser"]
    Next["Next.js 16 Dashboard"]
  end

  Browser -->|"HTTPS (TLS 1.3)"| Nginx
  Nginx -->|"/"| Next
  Nginx -->|"/api/v1/* & SSE"| Axum
  Agent -->|"gRPC mTLS (TLS 1.3)"| Tonic
  Tonic -->|"CSR Sign / Verify"| PKI
  Tonic -->|"Publish scan/remediation envelopes"| NATS
  NATS -->|"Durable pull consumer"| Worker
  Worker -->|"Batched SQLx (with_tenant_tx)"| PG
  Worker -->|"Publish UI events"| NATS
  NATS -->|"Org-scoped event stream"| Axum
  Axum -->|"RLS-scoped SQLx queries"| PG
  Axum -->|"Dispatch signed commands"| NATS
  NATS -->|"Route command to connected agent"| Tonic
  Axum -->|"Sign remediation payload"| PKI
```

Key separation of concerns:

- **Tonic gRPC** terminates mTLS connections and relays commands/chunks over NATS JetStream; it never blocks on heavy DB ingestion.
- **Worker** performs chunk reassembly, OpenSCAP/Trivy parsing, drift diffing, and bulk TimescaleDB writes.
- **Axum** serves REST APIs (documented with `utoipa`) and streams real-time events over SSE directly from NATS org-scoped subjects.

---

## 2. Agent CSR Enrollment & Certificate Auto-Rotation

```mermaid
sequenceDiagram
  participant Admin as "Admin (Dashboard/API)"
  participant API as "Axum Backend"
  participant DB as "PostgreSQL (RLS)"
  participant Agent as "Rust Agent"
  participant GRPC as "Tonic gRPC"
  participant CA as "Internal CA / External PKI"

  Admin->>API: "POST /api/v1/enrollment-tokens (org_id, host_group_id, ttl)"
  API->>DB: "Store SHA-256(token), expires_at, max_uses"
  API-->>Admin: "Return plaintext join token once"

  Note over Agent: "First boot: generate keypair locally (never leaves host)"
  Agent->>GRPC: "Enroll(token, CSR, host_metadata) [TLS 1.3, no client cert]"
  GRPC->>DB: "Validate token hash, expiry, remaining uses"
  GRPC->>CA: "Sign CSR -> SAN: spiffe://aegis.local/org/{org_id}/agent/{agent_id}"
  CA-->>GRPC: "Signed leaf cert + CA chain"
  GRPC->>DB: "Insert agent + agent_certificates + decrement token + audit_log"
  GRPC-->>Agent: "EnrollResponse(agent_id, org_id, cert_pem, ca_pem, remediation_pubkey)"

  Agent->>GRPC: "ControlStream() [mutual TLS 1.3]"
  Note over Agent: "At 70% cert lifetime elapsed"
  Agent->>GRPC: "RenewCertificate(new_CSR) [existing mTLS cert]"
  GRPC->>CA: "Sign new CSR for same agent_id/org_id"
  GRPC->>DB: "Record new serial + schedule old cert expiry"
  GRPC-->>Agent: "RenewCertificateResponse(new_cert_pem)"
```

---

## 3. Scan Execution & Decoupled Ingestion

```mermaid
sequenceDiagram
  participant User as "Operator (Dashboard)"
  participant Axum as "Axum REST + SSE"
  participant NATS as "NATS JetStream"
  participant Tonic as "Tonic gRPC"
  participant Agent as "Rust Agent Actor"
  participant Worker as "Ingestion Worker"
  participant DB as "TimescaleDB (RLS)"

  User->>Axum: "POST /api/v1/scans (agent_id, policy_id)"
  Axum->>DB: "Insert scan_job (status=queued) + audit_log"
  Axum->>NATS: "Publish ScanCommand to AEGIS_EVENTS / control subject"
  NATS-->>Tonic: "Deliver command to active agent stream"
  Tonic-->>Agent: "ServerMessage::ScanCommand"

  Agent->>Agent: "Spawn OpenScapRunner or TrivyRunner (no shell)"
  loop "64 KB chunks"
    Agent-->>Tonic: "AgentMessage::ScanResultChunk(seq, bytes, sha256_final)"
    Tonic->>NATS: "Publish to aegis.org.{org_id}.scans.incoming"
  end

  Worker->>NATS: "Pull scan chunks (durable consumer)"
  Worker->>Worker: "Verify checksum, assemble, parse & normalize, compute drift"
  Worker->>DB: "with_tenant_tx: insert scan_result + findings + update job & score"
  Worker->>NATS: "Publish scan.completed to aegis.org.{org_id}.events.scans"
  NATS-->>Axum: "SSE event fan-out"
  Axum-->>User: "SSE: scan.completed -> TanStack Query invalidates cache"
```

---

## 4. Human-Approved Signed Remediation

```mermaid
sequenceDiagram
  participant Op as "Operator"
  participant Appr as "Approver (Admin/Owner)"
  participant Axum as "Axum REST API"
  participant Signer as "Ed25519 Signer"
  participant DB as "PostgreSQL (RLS)"
  participant NATS as "NATS JetStream"
  participant Agent as "Rust Agent"

  Op->>Axum: "POST /api/v1/remediations (agent_id, fixer_or_rule_id, dry_run=true)"
  Axum->>DB: "Insert remediation_request (status=pending_approval) + audit_log"

  Appr->>Axum: "POST /api/v1/remediations/{id}/approve"
  Axum->>DB: "Check role, host-group scope, optional two-person rule"
  Axum->>Signer: "Sign canonical payload (org_id, agent_id, req_id, nonce, exp, action)"
  Signer-->>Axum: "Ed25519 signature + key_id"
  Axum->>DB: "Update status=approved + insert remediation_execution + audit_log"
  Axum->>NATS: "Publish signed RemediationCommand"

  NATS-->>Agent: "Deliver via Tonic ControlStream"
  Agent->>Agent: "Verify Ed25519 sig, expiry, org/agent ID, replay nonce"
  Agent->>Agent: "Run allowlisted fixer or oscap --remediate (no shell)"
  Agent-->>NATS: "Stream RemediationResult (exit_code, stdout/stderr digest, changed_rules)"
  NATS-->>DB: "Worker persists execution result + immutable audit_log"
```

---

## 5. Multi-Tenant Request & RLS Lifecycle

```mermaid
flowchart TD
  Req["Incoming REST / SSE / gRPC Request"] --> Auth["Verify JWT/OIDC Session or Agent mTLS Cert"]
  Auth --> Ctx["Construct TenantContext (org_id, actor_id, role, host_groups)"]
  Ctx --> Perm["Check Fixed RBAC Role & Host-Group Scope"]
  Perm --> Tx["with_tenant_tx: BEGIN + SELECT set_config('app.current_org_id', org_id, true)"]
  Tx --> Query["Execute sqlx::query! (Forced PostgreSQL RLS filters every row)"]
  Query --> Commit["COMMIT (setting cleared automatically on tx end)"]
```

Why `set_config(..., true)` inside a transaction matters:

- The setting is **transaction-local** (`is_local = true`). When a pooled connection returns to SQLx's pool, `app.current_org_id` automatically resets to empty, preventing cross-tenant leakage across reused connections.
- Because `aegis_app` has no `BYPASSRLS` privilege and every tenant table uses `FORCE ROW LEVEL SECURITY`, forgetting a `WHERE org_id = ...` clause still returns zero rows from other tenants.

---

## 6. Live SSE Fan-Out

- `apps/backend` subscribes to NATS subjects matching `aegis.org.<org_id>.events.>` per authenticated SSE client (or via a multiplexed per-org Tokio broadcast hub to keep NATS subscriptions bounded at high user counts).
- Before emitting an event carrying a `host_group_id` or `agent_id`, Axum checks the user's host-group scope.
- Nginx disables response buffering for `/api/v1/events/stream` (`proxy_buffering off; proxy_read_timeout 3600s;`).
- Dashboard sends lightweight TanStack Query invalidations on events (e.g., `scan.completed`, `agent.heartbeat`, `remediation.updated`).

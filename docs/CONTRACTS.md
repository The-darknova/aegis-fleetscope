# Aegis FleetScope v3.0 - Contracts

All inter-service interfaces are strictly typed and versioned. Update this file whenever Protobuf, NATS subjects, REST endpoints, or SSE event shapes change.

---

## 1. gRPC / Protobuf Contract (`packages/shared-proto`)

**File**: `packages/shared-proto/proto/aegis/v1/agent.proto`  
**Package**: `aegis.v1`

### Service Definition

```protobuf
service AgentService {
  // Unauthenticated-mTLS ONLY: requires short-lived org-scoped join token + PKCS#10 CSR.
  rpc Enroll(EnrollRequest) returns (EnrollResponse);

  // Requires valid client mTLS cert; rotates cert for same (org_id, agent_id).
  rpc RenewCertificate(RenewCertificateRequest) returns (RenewCertificateResponse);

  // Requires valid client mTLS cert; persistent bidirectional control & telemetry stream.
  rpc ControlStream(stream AgentMessage) returns (stream ServerMessage);
}
```

### Core Messages

- `EnrollRequest`:
  - `string enrollment_token` (plaintext one-time/bounded token over TLS 1.3)
  - `bytes csr_pem` (PKCS#10 CSR; private key never leaves agent)
  - `HostMetadata host` (`hostname`, `kind`, `os_name`, `os_version`, `kernel_version`, `arch`, `agent_version`, `capabilities`)
- `EnrollResponse`:
  - `string agent_id` (UUID)
  - `string org_id` (UUID)
  - `bytes client_cert_pem`
  - `bytes ca_cert_pem`
  - `repeated SigningPublicKey remediation_public_keys` (`key_id`, `ed25519_pubkey`)
  - `string not_after_rfc3339`
- `RenewCertificateRequest`: `bytes csr_pem`
- `RenewCertificateResponse`: `bytes client_cert_pem`, `bytes ca_cert_pem`, `repeated SigningPublicKey remediation_public_keys`, `string not_after_rfc3339`
- `AgentMessage` (`oneof payload`):
  - `Heartbeat heartbeat` (`agent_id`, `uptime_secs`, `ram_bytes`, `cpu_pct`, `active_jobs`)
  - `HostInventory inventory` (`host`, `packages_count`, `containers_count`, `k8s_summary_json`)
  - `ScanResultChunk scan_chunk` (`scan_job_id`, `engine`, `seq`, `bytes data`, `bool is_final`, `string sha256_total`, `string error`)
  - `RemediationResult remediation_result` (`remediation_request_id`, `nonce`, `bool dry_run`, `int32 exit_code`, `bool changed`, `string output_summary`, `string output_sha256`, `started_at`, `completed_at`)
  - `CommandAck ack` (`command_id`, `bool accepted`, `string message`)
- `ServerMessage` (`oneof payload`):
  - `ScanCommand scan` (`scan_job_id`, `policy_id`, `engine`, `target_type`, `profile_id`, `content_ref`, `content_sha256`)
  - `RemediationCommand remediation` (`remediation_request_id`, `org_id`, `agent_id`, `kind`, `target_ref`, `bool dry_run`, `string nonce`, `string expires_at_rfc3339`, `string signing_key_id`, `bytes canonical_payload`, `bytes ed25519_signature`)
  - `CancelCommand cancel` (`command_id`)
  - `Ping ping` (`int64 unix_ms`)

**Invariant**: On `RenewCertificate` and `ControlStream`, the server derives `org_id` and `agent_id` strictly from the verified mTLS client certificate SPIFFE URI (`spiffe://aegis.local/org/<org_id>/agent/<agent_id>`). Mismatched IDs inside message payloads are rejected and logged as security events.

---

## 2. NATS JetStream Streams & Subjects

| Stream | Subjects | Retention | Storage | Max Age | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `AEGIS_SCANS` | `aegis.org.*.scans.incoming` | WorkQueue | File | 7d | 64 KB scan chunks & trailers |
| `AEGIS_REMEDIATIONS` | `aegis.org.*.remediations.results` | WorkQueue | File | 30d | Signed remediation execution results |
| `AEGIS_CONTROL` | `aegis.org.*.agents.*.commands` | Limits | File | 24h | Pending scan/remediation commands for Tonic |
| `AEGIS_EVENTS` | `aegis.org.*.events.*` | Limits | Memory/File | 1h | Real-time UI events fanned out over SSE |

Subject naming rules:
- Always scoped under `aegis.org.<org_id>.` so subscriptions cannot cross tenants.
- `AEGIS_EVENTS` sub-topics: `agents`, `scans`, `findings`, `remediations`, `audit`.

---

## 3. REST API Contract (`/api/v1/*`)

**Contract source of truth**: Rust `utoipa` annotations -> `packages/openapi/openapi.json` -> generated TypeScript client in `packages/api-client`.

| Method | Path | Min Role | Scope | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Public | Global | Liveness/readiness probe |
| `POST` | `/api/v1/auth/login` | Public | Global | Local Argon2id login -> JWT + refresh cookie/token |
| `POST` | `/api/v1/auth/refresh` | Public | Global | Rotate opaque refresh token |
| `POST` | `/api/v1/auth/logout` | Any auth | Org | Revoke refresh token family |
| `GET` | `/api/v1/auth/oidc/start` | Public | Global | Start OIDC Authorization Code + PKCE flow |
| `GET` | `/api/v1/auth/oidc/callback` | Public | Global | Complete OIDC login & issue session |
| `GET` | `/api/v1/auth/me` | `auditor` | Org | Current user, role, org, allowed host groups |
| `GET` | `/api/v1/orgs/current` | `auditor` | Org | Active org metadata & remediation policy |
| `PATCH` | `/api/v1/orgs/current` | `owner` | Org | Update org settings / OIDC config |
| `GET` | `/api/v1/orgs/members` | `admin` | Org | List org members & roles |
| `POST` | `/api/v1/orgs/members` | `admin` | Org | Invite/add member (cannot grant `owner` unless `owner`) |
| `PATCH` | `/api/v1/orgs/members/{id}` | `admin` | Org | Update member role / host-group scoping |
| `GET` | `/api/v1/host-groups` | `auditor` | Group | List host groups |
| `POST` | `/api/v1/host-groups` | `admin` | Org | Create host group |
| `DELETE` | `/api/v1/host-groups/{id}` | `admin` | Org | Delete empty host group |
| `GET` | `/api/v1/enrollment-tokens` | `admin` | Org | List token metadata (never plaintext) |
| `POST` | `/api/v1/enrollment-tokens` | `admin` | Org | Mint short-lived join token (returned once) |
| `DELETE` | `/api/v1/enrollment-tokens/{id}` | `admin` | Org | Revoke token |
| `GET` | `/api/v1/agents` | `auditor` | Group | Paginated fleet inventory & live status |
| `GET` | `/api/v1/agents/{id}` | `auditor` | Group | Agent detail, certs, latest scores |
| `PATCH` | `/api/v1/agents/{id}` | `operator` | Group | Reassign host group |
| `POST` | `/api/v1/agents/{id}/revoke` | `admin` | Org | Revoke agent mTLS cert & disconnect |
| `GET` | `/api/v1/policies` | `auditor` | Org | List OpenSCAP/Trivy policies |
| `POST` | `/api/v1/policies` | `admin` | Org | Create policy |
| `PATCH` | `/api/v1/policies/{id}` | `admin` | Org | Update/toggle policy |
| `DELETE` | `/api/v1/policies/{id}` | `admin` | Org | Delete policy |
| `GET` | `/api/v1/scans` | `auditor` | Group | List scan jobs |
| `POST` | `/api/v1/scans` | `operator` | Group | Queue on-demand scan job |
| `GET` | `/api/v1/scans/{id}` | `auditor` | Group | Scan job & result summary |
| `GET` | `/api/v1/compliance/history` | `auditor` | Group | TimescaleDB historical score series |
| `GET` | `/api/v1/findings/compliance` | `auditor` | Group | Filterable OpenSCAP findings & drift state |
| `GET` | `/api/v1/findings/vulnerabilities` | `auditor` | Group | Filterable Trivy CVEs/misconfigs/secrets |
| `GET` | `/api/v1/remediations` | `auditor` | Group | List remediation requests & executions |
| `POST` | `/api/v1/remediations` | `operator` | Group | Create remediation request (`dry_run` supported) |
| `POST` | `/api/v1/remediations/{id}/approve` | `admin` | Group | Approve, Ed25519-sign & dispatch command |
| `POST` | `/api/v1/remediations/{id}/reject` | `admin` | Group | Reject pending remediation request |
| `GET` | `/api/v1/audit-logs` | `auditor` | Org | Paginated append-only audit logs |
| `GET` | `/api/v1/events/stream` | `auditor` | Group | SSE live event stream |

---

## 4. SSE Event Contract (`/api/v1/events/stream`)

Standard `text/event-stream` framing with JSON payload:

```text
id: <event_uuid>
event: <event_type>
data: {"org_id":"...","agent_id":"...","host_group_id":"...","resource_id":"...","status":"...","occurred_at":"..."}
```

Event types:
- `agent.heartbeat`
- `agent.enrolled`
- `agent.revoked`
- `scan.status_changed`
- `scan.completed`
- `remediation.updated`
- `keepalive` (comment/event every 25s to hold proxy connections open)

All events respect tenant (`org_id`) and host-group scoping before emission.

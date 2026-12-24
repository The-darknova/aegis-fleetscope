# Aegis FleetScope v3.0 - Management & Operations Guide

This guide covers day-2 operations, administration, key rotation, backup/restore, security audits, and troubleshooting for Aegis FleetScope v3.0.

For initial deployment and configuration references, see [docs/INSTALLATION.md](./INSTALLATION.md).

---

## 1. Control Plane CLI & Process Management

The `aegis-backend` binary exposes five subcommands (defined in [apps/backend/src/main.rs](../apps/backend/src/main.rs)):

| Command | Purpose |
| :--- | :--- |
| `aegis-backend serve` | Runs the Axum HTTP/SSE API (`HTTP_BIND_ADDR`) and Tonic TLS 1.3 mTLS gRPC server (`GRPC_BIND_ADDR`), revocation listener, NATS control dispatcher, and SSE bridge. |
| `aegis-backend worker` | Runs the NATS JetStream consumers (scans, remediations, telemetry/heartbeats) and the stale agent reaper. |
| `aegis-backend migrate` | Applies embedded SQLx migrations using `MIGRATOR_DATABASE_URL` (falls back to `DATABASE_URL`). |
| `aegis-backend seed` | Seeds idempotent dev org, owner user, default host group, and enrollment token. Blocked outside `AEGIS_ENV=dev`. |
| `aegis-backend export-openapi [--out path]` | Exports deterministic OpenAPI 3.1 JSON (does not require database/NATS connectivity). |

### Scaling & Graceful Shutdown

- **`serve` and `worker` scale independently**: Run multiple `serve` replicas behind a TLS 1.3 edge (with SSE sticky-free broadcast via NATS `AEGIS_EVENTS`) and multiple `worker` replicas sharing durable JetStream pull consumers.
- **Graceful shutdown**: Both `serve` and `worker` trap `SIGINT` (Ctrl+C) and drain active HTTP/gRPC/NATS listeners cleanly via a shared `tokio::sync::watch` shutdown channel.
- **Health probes**: `GET /api/v1/health` checks both PostgreSQL (`SELECT 1`) and NATS connection state, returning `200 OK` (`{"status":"ok","database_ok":true,"nats_ok":true}`) or `503 Service Unavailable` (`"status":"degraded"`).

---

## 2. Organizations, Users, RBAC & OIDC SSO Administration

### Fixed Role Hierarchy

Every organization membership assigns one of four roles (full matrix in [docs/SECURITY.md](./SECURITY.md#4-rbac-permission-matrix)):

| Role | Summary of Permissions |
| :--- | :--- |
| `owner` | Full org control, grant/revoke `owner`, edit org settings (`require_two_person_remediation`, `oidc_config`). |
| `admin` | Manage members (up to `admin`), host groups, policies, enrollment tokens, agent revocation, approve/reject/sign remediations, view audit logs. |
| `operator` | View fleet/findings, trigger scans, reassign agent host groups, request remediations (restricted to `allowed_host_group_ids` when non-empty). |
| `auditor` | Read-only access to fleet, scans, findings, history, SSE, and audit logs. |

### Managing Organization Members

Use the `/admin` dashboard page or the REST API (Bearer JWT required):

- **List members**: `GET /api/v1/orgs/members`
- **Invite / add member**: `POST /api/v1/orgs/members`
- **Update role or scoped host groups**: `PATCH /api/v1/orgs/members/{id}`

Authentication tokens:
- **Access token**: EdDSA (Ed25519) JWT with 15-minute lifetime.
- **Refresh token**: Opaque 256-bit random token stored hashed (SHA-256) in `refresh_tokens`, rotated on every `POST /api/v1/auth/refresh` with `family_id` reuse detection (replaying an already-rotated token revokes the entire token family).
- **Logout**: `POST /api/v1/auth/logout` revokes the refresh token family.

### Configuring Organization Settings & OIDC PKCE SSO

Only `owner` may modify org settings via `PATCH /api/v1/orgs/current`:

```json
{
  "require_two_person_remediation": true,
  "oidc_config": {
    "issuer_url": "https://idp.example.com/realms/aegis",
    "client_id": "aegis-fleetscope"
  }
}
```

Ensure the backend's `OIDC_REDIRECT_URL` matches the exact redirect URI registered with your IdP (for browser SSO via the dashboard, default is `https://<host>/auth/oidc/callback`).

Inspect the active configuration via `GET /api/v1/orgs/current`.

---

## 3. Fleet, Host Groups & Agent Lifecycle

### Host Groups

Organize endpoints and scope `operator` RBAC permissions using host groups:

- **List**: `GET /api/v1/host-groups`
- **Create**: `POST /api/v1/host-groups`
- **Delete**: `DELETE /api/v1/host-groups/{id}`
- **Reassign agent**: `PATCH /api/v1/agents/{id}`

### Enrollment Tokens

Mint short-lived, usage-capped tokens via `/policies` in the dashboard or REST:

- **List tokens**: `GET /api/v1/enrollment-tokens`
- **Create token**: `POST /api/v1/enrollment-tokens` (plaintext token is returned only once; database stores its SHA-256 hash)
- **Revoke token**: `DELETE /api/v1/enrollment-tokens/{id}`

### Certificate Auto-Renewal, Heartbeats & Stale Agent Reaper

- **Auto-renewal**: Agents proactively renew their mTLS leaf certificate when **70%** of `AGENT_CERT_TTL_DAYS` (default 7 days) has elapsed, hot-reloading the new cert on `ControlStream` without restart.
- **Heartbeat & stale reaper**: Agents emit heartbeats every `heartbeat_interval_secs` (default 15s). The `worker` runs `run_stale_agent_reaper` every **30 seconds** and marks any agent with no heartbeat for **90 seconds** as `offline`.

### Immediate Agent Revocation

Revoke a compromised or decommissioned agent immediately via the dashboard or API:

```bash
curl -X POST "https://aegis.example.com/api/v1/agents/<AGENT_ID>/revoke" \
  -H "Authorization: Bearer <ADMIN_OR_OWNER_TOKEN>"
```

Effects:
1. Sets `agents.status = 'revoked'` and records `agent_certificates.revoked_at`.
2. Publishes an agent event on `aegis.org.<org_id>.events.agents`.
3. `spawn_revocation_listener` on every `aegis-backend serve` replica immediately drops the agent's active gRPC `ControlStream`.
4. Subsequent `ControlStream` or `RenewCertificate` calls with that certificate are rejected.

---

## 4. Compliance Policies, Scanning & Drift Tracking

### Managing Policies

Policies define OpenSCAP profiles/datastreams or Trivy scan targets:

- **List**: `GET /api/v1/policies`
- **Create**: `POST /api/v1/policies` (`engine`: `openscap` or `trivy`)
- **Update**: `PATCH /api/v1/policies/{id}`
- **Delete**: `DELETE /api/v1/policies/{id}`

### Triggering Scans & Watching Live Updates

- **Trigger scan**: `POST /api/v1/scans`
- **List scans**: `GET /api/v1/scans`
- **Inspect scan details**: `GET /api/v1/scans/{id}`
- **Compliance score history**: `GET /api/v1/compliance/history`
- **Drill into findings**:
  - `GET /api/v1/findings/compliance`
  - `GET /api/v1/findings/vulnerabilities`
- **Live SSE stream**: `GET /api/v1/events/stream` streams org-scoped events bridged from `aegis.org.<org_id>.events.*`.

---

## 5. Human-Approved Signed Remediation & Audit Logging

Aegis never executes arbitrary shell commands on endpoints. Every remediation follows a strictly controlled workflow:

1. **Request** (`operator`, `admin`, or `owner`): `POST /api/v1/remediations` with `agent_id`, `kind`, `target_ref`, and `dry_run` (`true` recommended first).
2. **Review** (`admin` or `owner`):
   - **Approve & sign**: `POST /api/v1/remediations/{id}/approve`
   - **Reject**: `POST /api/v1/remediations/{id}/reject`
   - When `require_two_person_remediation` is enabled on the organization, the approver must be a different user from the requester.
3. **Sign & Dispatch**: Backend constructs the canonical payload and signs it with Ed25519 using `REMEDIATION_SIGNING_KEY_ID` (`kid`):
   ```text
   version || org_id || agent_id || remediation_request_id || kind || target_ref || dry_run || nonce || expires_at_rfc3339
   ```
   The command is dispatched via NATS `AEGIS_CONTROL` to the agent's active `ControlStream`.
4. **Agent Verification**: Before executing anything, `aegis-agent` verifies:
   - `signing_key_id` is trusted.
   - Ed25519 signature matches exact canonical payload bytes.
   - `org_id` and `agent_id` match its enrolled mTLS certificate identity.
   - Current time is strictly before `expires_at_rfc3339`.
   - `nonce` has never been executed before (persisted in `state_dir`).
   - `kind` and `target_ref` pass strict allowlist/regex checks.
5. **Execution & Audit**: Output summary (capped at 4096 bytes) and exit status return over `ControlStream`, persist to PostgreSQL, emit a `remediations` SSE event, and record immutable entries in `audit_logs`.

### Supported Remediation Kinds & Allowlisted Built-in Fixers

Source: [apps/agent/src/remediation/fixers.rs](../apps/agent/src/remediation/fixers.rs)

- **`oscap_rule`**: Executes `oscap` directly (via `tokio::process::Command`, never a shell) against `oscap_remediation_content`.
- **`builtin_fixer`**: Restricted strictly to this allowlist:
  - `aegis.dry_run_noop`
  - `sysctl.net_ipv4_ip_forward_disable`
  - `sshd.permit_root_login_no`
  - `file_perms.etc_shadow_0000`

### Reviewing Immutable Audit Logs

The `audit_logs` table is append-only for `aegis_app` (updates and deletes are blocked at the database layer). Query via `/admin` in the dashboard or:

```bash
curl -sS "https://aegis.example.com/api/v1/audit-logs" \
  -H "Authorization: Bearer <OWNER_ADMIN_OR_AUDITOR_TOKEN>"
```

---

## 6. PKI, TLS & Cryptographic Key Rotation

### Rotating the Backend gRPC or Edge TLS Server Certificate

1. Issue a new `server.crt` / `server.key` signed by the trusted CA with valid SANs.
2. Update the `aegis-tls-certs` Secret (Kubernetes) or `deploy/certs/dev/` (Compose) and `aegis-edge-tls` for Nginx Ingress.
3. Roll `aegis-backend serve` pods (`kubectl -n aegis rollout restart deployment/<release>-backend`) and reload Nginx (`nginx -s reload`).

### Rotating the JWT Ed25519 Keypair

1. Generate a new `jwt-ed25519.key` and `jwt-ed25519.pub`.
2. Update the mounted Secret and perform a rolling restart of `aegis-backend serve`.
3. Note: Access tokens expire in 15 minutes; clients refresh seamlessly via opaque refresh tokens stored in PostgreSQL.

### Rotating the Remediation Ed25519 Signing Key

1. Generate a new Ed25519 keypair and assign a new `REMEDIATION_SIGNING_KEY_ID` (for example, `prod-ed25519-v2`).
2. Distribute the new public key to agents before switching the control plane signer.
3. Update `REMEDIATION_SIGNING_KEY_ID`, `remediation-ed25519.key`, and `remediation-ed25519.pub` on `aegis-backend` and roll the deployment.
4. Remove the retired key ID only after all in-flight remediation commands signed with the old `kid` have expired or completed.

### Rotating the Root CA (`internal` PKI Mode)

1. Generate a new CA keypair (`ca.crt` / `ca.key`) and distribute the combined trust bundle (`old + new` CA certs) to all agents and servers.
2. Switch `aegis-backend` to sign new agent CSRs with the new CA key.
3. Wait at least one full `AGENT_CERT_TTL_DAYS` cycle (plus buffer) so every online agent auto-renews under the new CA (at 70% lifetime).
4. Re-enroll any offline agents, then remove the old CA cert from trust bundles.

---

## 7. Database, NATS & Backup/Restore Operations

### Applying Database Migrations

Always run migrations as `aegis_migrator` (never `aegis_app`):

```bash
MIGRATOR_DATABASE_URL="postgres://aegis_migrator:<PASSWORD>@<HOST>:5432/aegis_fleetscope" \
  aegis-backend migrate
```

Or with `sqlx-cli`:

```bash
DATABASE_URL="postgres://aegis_migrator:<PASSWORD>@<HOST>:5432/aegis_fleetscope" \
  sqlx migrate run --source packages/database/migrations
```

### Verifying Row-Level Security (RLS)

Confirm `aegis_app` cannot bypass RLS and critical tables enforce `FORCE ROW LEVEL SECURITY`:

```sql
SELECT rolname, rolsuper, rolbypassrls
FROM pg_roles
WHERE rolname IN ('aegis_app', 'aegis_migrator');

SELECT tablename, rowsecurity
FROM pg_tables
WHERE schemaname = 'public'
ORDER BY tablename;
```

Expected: `aegis_app` has `rolsuper = false` and `rolbypassrls = false`.

### PostgreSQL / TimescaleDB Backup & Restore

Backup (logical custom format, preserving schema, TimescaleDB data, and RLS policies):

```bash
pg_dump -Fc --no-owner --no-acl \
  -h <DB_HOST> -U postgres -d aegis_fleetscope \
  -f "aegis_backup_$(date -u +%Y%m%dT%H%M%SZ).dump"
```

Restore into a clean TimescaleDB database initialized with `aegis_migrator`, `aegis_app`, `pgcrypto`, and `timescaledb`:

```bash
pg_restore --clean --if-exists --exit-on-error \
  -h <DB_HOST> -U postgres -d aegis_fleetscope \
  aegis_backup_<TIMESTAMP>.dump
```

Also back up the control plane's signing keys and CA material (`ca.key`, `jwt-ed25519.key`, `remediation-ed25519.key`) in an encrypted secrets vault; database backups do not include these files.

### Inspecting NATS JetStream Streams

Source: [apps/backend/src/nats/subjects.rs](../apps/backend/src/nats/subjects.rs)

Aegis provisions four JetStream streams:

| Stream | Subject Pattern | Durable Consumer |
| :--- | :--- | :--- |
| `AEGIS_SCANS` | `aegis.org.*.scans.incoming` | `worker-scans-ingestor` |
| `AEGIS_REMEDIATIONS` | `aegis.org.*.remediations.results` | `worker-remediation-ingestor` |
| `AEGIS_CONTROL` | `aegis.org.*.agents.*.commands` | (control dispatcher) |
| `AEGIS_EVENTS` | `aegis.org.*.events.*` | (SSE bridge & revocation listener) |

Check health and JetStream status via the NATS HTTP monitor port (`8222`):

```bash
curl -sfS http://127.0.0.1:8222/healthz
curl -sfS http://127.0.0.1:8222/jsz | head -n 60
```

If `nats` CLI is installed:

```bash
nats stream ls
nats stream info AEGIS_SCANS
nats consumer ls AEGIS_SCANS
```

---

## 8. Upgrades, Quality Gates & Security Audits

Before cutting or rolling out an upgrade, run the full verification and security gates:

```bash
# Full local stack + migrations + lint + unit/integration tests
make dev-up && make check

# Verify OpenAPI 3.1 spec and TypeScript client have zero drift
make codegen && git diff --exit-code packages/openapi packages/api-client

# Full Playwright E2E suite in computer sandbox
make e2e

# Dependency vulnerability audit (Rust)
cargo audit

# Filesystem & container image scans (Trivy)
trivy fs --scanners vuln,misconfig,secret --severity HIGH,CRITICAL --exit-code 1 .
trivy image --severity HIGH,CRITICAL --exit-code 1 aegis-fleetscope/backend:3.0.0
trivy image --severity HIGH,CRITICAL --exit-code 1 aegis-fleetscope/dashboard:3.0.0

# Helm chart validation
helm lint deploy/helm/aegis-fleetscope
helm template aegis deploy/helm/aegis-fleetscope >/dev/null
```

---

## 9. Troubleshooting Runbook

| Symptom | Likely Cause | Resolution |
| :--- | :--- | :--- |
| Backend exits: `refusing to start in production with dev DATABASE_URL` | `AEGIS_ENV=production` is set with `aegis_app_dev` in `DATABASE_URL`. | Set a production `DATABASE_URL` using a strong password for `aegis_app`. |
| Backend exits: `missing required environment variable ... outside AEGIS_ENV=dev` | One of the required vars (`DATABASE_URL`, `NATS_URL`, cert/key paths, `REMEDIATION_SIGNING_KEY_ID`) is unset in production. | Provide all required variables listed in [INSTALLATION.md](./INSTALLATION.md#6-complete-configuration-reference). |
| `seed` fails: `refusing to run dev seed outside AEGIS_ENV=dev` | Attempted to run `aegis-backend seed` in production mode. | `seed` is strictly dev-only. Bootstrap production users via auth/admin setup. |
| Agent fails mTLS handshake or certificate verification | `server.crt` SAN does not match `server_endpoint` host, wrong `ca.crt`, or clock skew. | Reissue `server.crt` with matching DNS/IP SANs (or set `server_domain_override`), sync NTP, and verify `ca.crt`. |
| Dashboard SSE updates stall or only appear on refresh | Reverse proxy buffering `/api/v1/events/stream`. | Ensure Nginx sets `proxy_buffering off`, `proxy_cache off`, `X-Accel-Buffering: no`, and `proxy_read_timeout 3600s` (see `deploy/nginx/nginx.conf`). |
| Agent repeatedly flips to `offline` | Heartbeat blocked, clock skew >90s, or `worker` reaper running while `aegis-agent` cannot reach gRPC `50051`. | Check `journalctl -u aegis-agent`, verify TCP connectivity on `50051`, verify NTP sync, and confirm `aegis-worker` is healthy. |
| Remediation rejected by agent (`signing_key_id`, signature, expiry, or nonce) | Key rotation mismatch, command TTL expired (15m default), wrong agent identity, or duplicate nonce replay. | Verify `REMEDIATION_SIGNING_KEY_ID` and agent trust key match, sync host clocks, and submit a fresh remediation request instead of replaying. |
| OIDC callback fails with redirect URI mismatch | IdP redirect URI differs from backend `OIDC_REDIRECT_URL`. | Note that `.env.example` lists `/api/v1/auth/oidc/callback`, whereas `config.rs`, `docker-compose.yml`, and `values.yaml` default to `/auth/oidc/callback` (the dashboard callback page). Align your IdP config and `OIDC_REDIRECT_URL` to the exact same URI. |
| `make codegen` shows unexpected diff | REST routes or `utoipa` DTOs changed without regenerating client types. | Commit regenerated `packages/openapi/openapi.json` and `packages/api-client/` in the same commit/PR. |
| `aegis_app` permission denied during migration | Running `migrate` with `aegis_app` instead of `aegis_migrator`. | Set `MIGRATOR_DATABASE_URL` to the `aegis_migrator` role when invoking `aegis-backend migrate`. |

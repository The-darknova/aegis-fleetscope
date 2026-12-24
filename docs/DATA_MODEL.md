# Aegis FleetScope v3.0 - Data Model

**Database**: PostgreSQL 16 + TimescaleDB  
**Migrations Path**: `packages/database/migrations/`  
**Roles**:
- `aegis_migrator`: owns schema, runs migrations and TimescaleDB policies, and holds `BYPASSRLS` solely so tightly scoped pre-tenant `SECURITY DEFINER` lookup functions can query `FORCE ROW LEVEL SECURITY` tables with `SET row_security = off`.
- `aegis_app`: application runtime role (`NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOBYPASSRLS`).

---

## 1. Mandatory Row-Level Security (RLS) Template

Every tenant-scoped table MUST apply this pattern immediately upon creation:

```sql
ALTER TABLE <table> ENABLE ROW LEVEL SECURITY;
ALTER TABLE <table> FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_<table> ON <table>
    USING (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);
```

Application helper invariant (`packages/database`):

```sql
-- Executed at the start of every with_tenant_tx(...)
SELECT set_config('app.current_org_id', $1, true);
```

---

## 2. Entity Relationship Overview

```mermaid
erDiagram
  organizations ||--o{ org_memberships : "has"
  users ||--o{ org_memberships : "joins"
  organizations ||--o{ host_groups : "organizes"
  organizations ||--o{ enrollment_tokens : "issues"
  organizations ||--o{ agents : "owns"
  host_groups ||--o{ agents : "groups"
  agents ||--o{ agent_certificates : "authenticates_with"
  organizations ||--o{ policies : "defines"
  agents ||--o{ scan_jobs : "runs"
  policies ||--o{ scan_jobs : "guides"
  scan_jobs ||--o{ scan_results : "produces"
  scan_results ||--o{ compliance_findings : "records"
  scan_results ||--o{ vulnerability_findings : "records"
  agents ||--o{ remediation_requests : "targets"
  remediation_requests ||--o{ remediation_executions : "executes"
  organizations ||--o{ audit_logs : "audits"
```

---

## 3. Core Tables

### 3.1 Identity & Multi-Tenancy

#### `organizations` (Global Tenant Root)
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | PK, default `gen_random_uuid()` | Tenant identifier |
| `slug` | `TEXT` | UNIQUE, NOT NULL | URL-safe tenant slug |
| `name` | `TEXT` | NOT NULL | Display name |
| `require_two_person_remediation` | `BOOLEAN` | NOT NULL, default `false` | Forbids self-approval when `true` |
| `oidc_config` | `JSONB` | NULL | Encrypted/non-secret IdP metadata (`issuer_url`, `client_id`, `role_map`) |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | |

#### `users` (Global Identities)
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | PK, default `gen_random_uuid()` | |
| `email` | `TEXT` | UNIQUE, NOT NULL, CHECK (`email = lower(email)`) | Lowercased canonical email |
| `display_name` | `TEXT` | NOT NULL | |
| `password_hash` | `TEXT` | NULL | Argon2id PHC string; NULL for OIDC-only users |
| `auth_provider` | `TEXT` | NOT NULL | `'local'` or `'oidc'` |
| `oidc_subject` | `TEXT` | NULL | `(oidc_issuer, oidc_subject)` unique when non-null |
| `oidc_issuer` | `TEXT` | NULL | |
| `is_active` | `BOOLEAN` | NOT NULL, default `true` | |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | |

#### `refresh_tokens` (Global Session Store)
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | PK | |
| `user_id` | `UUID` | FK `users(id)` ON DELETE CASCADE | |
| `org_id` | `UUID` | FK `organizations(id)` ON DELETE CASCADE | Active org context |
| `token_hash` | `BYTEA` | UNIQUE, NOT NULL | SHA-256 of opaque refresh token |
| `family_id` | `UUID` | NOT NULL | Reuse detection family |
| `expires_at` | `TIMESTAMPTZ` | NOT NULL | |
| `revoked_at` | `TIMESTAMPTZ` | NULL | |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | |

#### `org_memberships` (Tenant-Scoped, RLS)
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | PK | |
| `org_id` | `UUID` | NOT NULL, FK `organizations(id)` | RLS key |
| `user_id` | `UUID` | NOT NULL, FK `users(id)` | |
| `role` | `TEXT` | NOT NULL, CHECK IN (`'owner'`, `'admin'`, `'operator'`, `'auditor'`) | Fixed RBAC role |
| `allowed_host_group_ids` | `UUID[]` | NOT NULL, default `'{}'` | Empty array = all org groups for role |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | |

Unique index: `(org_id, user_id)`.

#### `host_groups` (Tenant-Scoped, RLS)
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | PK | |
| `org_id` | `UUID` | NOT NULL, FK `organizations(id)` | RLS key |
| `name` | `TEXT` | NOT NULL | Unique within `org_id` |
| `description` | `TEXT` | NOT NULL, default `''` | |
| `tags` | `JSONB` | NOT NULL, default `'{}'` | Key/value selector metadata |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | |

Unique index: `(org_id, name)`.

---

### 3.2 Fleet, Enrollment & PKI

#### `enrollment_tokens` (Tenant-Scoped, RLS)
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | PK | |
| `org_id` | `UUID` | NOT NULL, FK `organizations(id)` | RLS key |
| `host_group_id` | `UUID` | NULL, FK `host_groups(id)` | Optional default assignment |
| `label` | `TEXT` | NOT NULL | Human-readable purpose |
| `token_hash` | `BYTEA` | UNIQUE, NOT NULL | SHA-256 of plaintext join token |
| `max_uses` | `INTEGER` | NOT NULL, default `1` | |
| `used_count` | `INTEGER` | NOT NULL, default `0` | |
| `expires_at` | `TIMESTAMPTZ` | NOT NULL | Short-lived (default 1h, max 24h) |
| `revoked_at` | `TIMESTAMPTZ` | NULL | |
| `created_by` | `UUID` | NOT NULL, FK `users(id)` | |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | |

#### `agents` (Tenant-Scoped, RLS)
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | PK | Assigned during enrollment |
| `org_id` | `UUID` | NOT NULL, FK `organizations(id)` | RLS key |
| `host_group_id` | `UUID` | NULL, FK `host_groups(id)` | |
| `hostname` | `TEXT` | NOT NULL | |
| `kind` | `TEXT` | NOT NULL, CHECK IN (`'linux_host'`, `'container_host'`, `'k8s_node'`) | Target type |
| `os_name` | `TEXT` | NOT NULL, default `''` | |
| `os_version` | `TEXT` | NOT NULL, default `''` | |
| `kernel_version` | `TEXT` | NOT NULL, default `''` | |
| `arch` | `TEXT` | NOT NULL, default `''` | |
| `agent_version` | `TEXT` | NOT NULL, default `''` | |
| `capabilities` | `TEXT[]` | NOT NULL, default `'{}'` | e.g. `{'oscap','trivy'}` |
| `status` | `TEXT` | NOT NULL, CHECK IN (`'online'`, `'offline'`, `'degraded'`, `'revoked'`) | |
| `last_seen_at` | `TIMESTAMPTZ` | NULL | Updated from heartbeats |
| `compliance_score` | `REAL` | NULL | Latest compliance percentage (0-100) |
| `vuln_critical_count` | `INTEGER` | NOT NULL, default `0` | |
| `vuln_high_count` | `INTEGER` | NOT NULL, default `0` | |
| `inventory` | `JSONB` | NOT NULL, default `'{}'` | Latest host/runtime snapshot |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | |

Indexes: `(org_id, status)`, `(org_id, host_group_id)`, `(org_id, hostname)`.

#### `agent_certificates` (Tenant-Scoped, RLS)
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | PK | |
| `org_id` | `UUID` | NOT NULL, FK `organizations(id)` | RLS key |
| `agent_id` | `UUID` | NOT NULL, FK `agents(id)` ON DELETE CASCADE | |
| `serial_hex` | `TEXT` | UNIQUE, NOT NULL | X.509 serial number |
| `fingerprint_sha256` | `BYTEA` | UNIQUE, NOT NULL | Leaf cert SHA-256 fingerprint |
| `issuer_kind` | `TEXT` | NOT NULL, CHECK IN (`'internal_ca'`, `'external_pki'`) | |
| `not_before` | `TIMESTAMPTZ` | NOT NULL | |
| `not_after` | `TIMESTAMPTZ` | NOT NULL | |
| `revoked_at` | `TIMESTAMPTZ` | NULL | |
| `revocation_reason` | `TEXT` | NULL | |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | |

---

### 3.3 Policies, Scans & Time-Series Telemetry

#### `policies` (Tenant-Scoped, RLS)
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | PK | |
| `org_id` | `UUID` | NOT NULL, FK `organizations(id)` | RLS key |
| `name` | `TEXT` | NOT NULL | |
| `engine` | `TEXT` | NOT NULL, CHECK IN (`'openscap'`, `'trivy'`) | |
| `target_type` | `TEXT` | NOT NULL, CHECK IN (`'host'`, `'filesystem'`, `'image'`, `'kubernetes'`) | |
| `profile_id` | `TEXT` | NOT NULL | e.g. XCCDF profile or Trivy check preset |
| `content_ref` | `TEXT` | NOT NULL | SCAP datastream ref or Trivy target |
| `content_sha256` | `TEXT` | NULL | Integrity check for SCAP content |
| `schedule_cron` | `TEXT` | NULL | Optional recurring scan schedule |
| `host_group_ids` | `UUID[]` | NOT NULL, default `'{}'` | Assigned groups |
| `is_enabled` | `BOOLEAN` | NOT NULL, default `true` | |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | |
| `updated_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | |

#### `scan_jobs` (Tenant-Scoped, RLS)
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | PK | |
| `org_id` | `UUID` | NOT NULL, FK `organizations(id)` | RLS key |
| `agent_id` | `UUID` | NOT NULL, FK `agents(id)` | |
| `policy_id` | `UUID` | NOT NULL, FK `policies(id)` | |
| `engine` | `TEXT` | NOT NULL, CHECK IN (`'openscap'`, `'trivy'`) | |
| `status` | `TEXT` | NOT NULL, CHECK IN (`'queued'`, `'running'`, `'ingesting'`, `'completed'`, `'failed'`, `'cancelled'`) | |
| `triggered_by` | `UUID` | NULL, FK `users(id)` | NULL for scheduled scans |
| `error_message` | `TEXT` | NULL | |
| `started_at` | `TIMESTAMPTZ` | NULL | |
| `completed_at` | `TIMESTAMPTZ` | NULL | |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | |

#### `scan_results` (TimescaleDB Hypertable, Tenant-Scoped, RLS)
- Primary key: `(id, scanned_at)` (TimescaleDB requirement: partitioning column in PK).
- Hypertable partitioned by `scanned_at` with chunk interval `7 days`.
- Retention policy: configurable (default `365 days`).
- Note on compression vs. Forced RLS (ADR 0007): TimescaleDB 2.17 disallows `timescaledb.compress` on hypertables with PostgreSQL Row-Level Security enabled (`compression cannot be used on table with row security`). Forced RLS takes precedence as a non-negotiable tenant isolation invariant; native chunk compression is intentionally omitted on the live `scan_results` hypertable.

| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | NOT NULL | |
| `scanned_at` | `TIMESTAMPTZ` | NOT NULL | Hypertable time dimension |
| `org_id` | `UUID` | NOT NULL | RLS key |
| `agent_id` | `UUID` | NOT NULL | |
| `scan_job_id` | `UUID` | NOT NULL | |
| `policy_id` | `UUID` | NOT NULL | |
| `engine` | `TEXT` | NOT NULL | `'openscap'` or `'trivy'` |
| `score` | `REAL` | NULL | 0-100 for compliance scans |
| `previous_score` | `REAL` | NULL | Prior comparable scan score |
| `score_delta` | `REAL` | NULL | Drift delta (`score - previous_score`) |
| `passed_count` | `INTEGER` | NOT NULL, default `0` | |
| `failed_count` | `INTEGER` | NOT NULL, default `0` | |
| `critical_count` | `INTEGER` | NOT NULL, default `0` | |
| `high_count` | `INTEGER` | NOT NULL, default `0` | |
| `medium_count` | `INTEGER` | NOT NULL, default `0` | |
| `low_count` | `INTEGER` | NOT NULL, default `0` | |
| `drift_new_failures` | `INTEGER` | NOT NULL, default `0` | Regressions since prior scan |
| `drift_resolved` | `INTEGER` | NOT NULL, default `0` | Remediated since prior scan |
| `payload_sha256` | `TEXT` | NOT NULL | Raw stream integrity hash |
| `summary` | `JSONB` | NOT NULL, default `'{}'` | Engine metadata |

#### `compliance_findings` (Tenant-Scoped, RLS)
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | PK | |
| `org_id` | `UUID` | NOT NULL | RLS key |
| `scan_result_id` | `UUID` | NOT NULL | Logical ref to `scan_results.id` |
| `scanned_at` | `TIMESTAMPTZ` | NOT NULL | |
| `agent_id` | `UUID` | NOT NULL, FK `agents(id)` | |
| `policy_id` | `UUID` | NOT NULL, FK `policies(id)` | |
| `rule_id` | `TEXT` | NOT NULL | XCCDF rule identifier |
| `title` | `TEXT` | NOT NULL | |
| `severity` | `TEXT` | NOT NULL, CHECK IN (`'critical'`, `'high'`, `'medium'`, `'low'`, `'unknown'`) | |
| `result` | `TEXT` | NOT NULL, CHECK IN (`'pass'`, `'fail'`, `'error'`, `'notapplicable'`, `'notchecked'`, `'fixed'`) | |
| `drift_state` | `TEXT` | NOT NULL, CHECK IN (`'unchanged'`, `'regressed'`, `'resolved'`, `'new'`) | |
| `remediation_available` | `BOOLEAN` | NOT NULL, default `false` | |
| `fixer_id` | `TEXT` | NULL | Allowlisted fixer or `oscap_rule` |

Indexes: `(org_id, agent_id, scanned_at DESC)`, `(org_id, rule_id, result)`.

#### `vulnerability_findings` (Tenant-Scoped, RLS)
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | PK | |
| `org_id` | `UUID` | NOT NULL | RLS key |
| `scan_result_id` | `UUID` | NOT NULL | |
| `scanned_at` | `TIMESTAMPTZ` | NOT NULL | |
| `agent_id` | `UUID` | NOT NULL, FK `agents(id)` | |
| `vuln_id` | `TEXT` | NOT NULL | CVE / GHSA / Trivy misconfig ID |
| `finding_kind` | `TEXT` | NOT NULL, CHECK IN (`'vulnerability'`, `'misconfig'`, `'secret'`) | |
| `target` | `TEXT` | NOT NULL | Image, path, or K8s manifest |
| `package_name` | `TEXT` | NOT NULL, default `''` | |
| `installed_version` | `TEXT` | NOT NULL, default `''` | |
| `fixed_version` | `TEXT` | NULL | |
| `severity` | `TEXT` | NOT NULL, CHECK IN (`'critical'`, `'high'`, `'medium'`, `'low'`, `'unknown'`) | |
| `title` | `TEXT` | NOT NULL, default `''` | |
| `drift_state` | `TEXT` | NOT NULL, CHECK IN (`'unchanged'`, `'new'`, `'resolved'`) | |

Indexes: `(org_id, agent_id, severity)`, `(org_id, vuln_id)`.

---

### 3.4 Automated Remediation & Immutable Audit Log

#### `remediation_requests` (Tenant-Scoped, RLS)
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | PK | |
| `org_id` | `UUID` | NOT NULL, FK `organizations(id)` | RLS key |
| `agent_id` | `UUID` | NOT NULL, FK `agents(id)` | |
| `kind` | `TEXT` | NOT NULL, CHECK IN (`'oscap_rule'`, `'builtin_fixer'`) | No shell kind allowed |
| `target_ref` | `TEXT` | NOT NULL | Rule ID or allowlisted fixer ID |
| `dry_run` | `BOOLEAN` | NOT NULL, default `true` | |
| `status` | `TEXT` | NOT NULL, CHECK IN (`'pending_approval'`, `'approved'`, `'rejected'`, `'dispatched'`, `'succeeded'`, `'failed'`, `'expired'`) | |
| `requested_by` | `UUID` | NOT NULL, FK `users(id)` | |
| `approved_by` | `UUID` | NULL, FK `users(id)` | |
| `approved_at` | `TIMESTAMPTZ` | NULL | |
| `rejection_reason` | `TEXT` | NULL | |
| `payload_digest` | `BYTEA` | NOT NULL | SHA-256 of canonical command |
| `signature` | `BYTEA` | NULL | Ed25519 signature set on approval |
| `signing_key_id` | `TEXT` | NULL | `kid` for key rotation |
| `nonce` | `UUID` | UNIQUE, NOT NULL | Replay protection |
| `expires_at` | `TIMESTAMPTZ` | NOT NULL | |
| `created_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | |

#### `remediation_executions` (Tenant-Scoped, RLS)
| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | PK | |
| `org_id` | `UUID` | NOT NULL | RLS key |
| `remediation_request_id` | `UUID` | NOT NULL, FK `remediation_requests(id)` | |
| `agent_id` | `UUID` | NOT NULL, FK `agents(id)` | |
| `dry_run` | `BOOLEAN` | NOT NULL | |
| `exit_code` | `INTEGER` | NOT NULL | |
| `changed` | `BOOLEAN` | NOT NULL | |
| `output_summary` | `TEXT` | NOT NULL, default `''` | Sanitized, size-bounded log |
| `output_sha256` | `TEXT` | NOT NULL | |
| `started_at` | `TIMESTAMPTZ` | NOT NULL | |
| `completed_at` | `TIMESTAMPTZ` | NOT NULL | |

#### `audit_logs` (Append-Only, Tenant-Scoped, RLS)
- Grants to `aegis_app`: **`SELECT`, `INSERT` only** (`REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM aegis_app`).

| Column | Type | Constraints | Notes |
| :--- | :--- | :--- | :--- |
| `id` | `UUID` | PK | |
| `org_id` | `UUID` | NOT NULL | RLS key |
| `occurred_at` | `TIMESTAMPTZ` | NOT NULL, default `now()` | |
| `actor_type` | `TEXT` | NOT NULL, CHECK IN (`'user'`, `'agent'`, `'system'`) | |
| `actor_id` | `UUID` | NULL | |
| `action` | `TEXT` | NOT NULL | e.g. `remediation.approved`, `agent.enrolled` |
| `resource_type` | `TEXT` | NOT NULL | |
| `resource_id` | `TEXT` | NOT NULL | |
| `outcome` | `TEXT` | NOT NULL, CHECK IN (`'success'`, `'denied'`, `'failure'`) | |
| `ip_address` | `INET` | NULL | |
| `metadata` | `JSONB` | NOT NULL, default `'{}'` | Never store secrets |

Indexes: `(org_id, occurred_at DESC)`, `(org_id, action, occurred_at DESC)`.

---

## 4. Pre-Tenant `SECURITY DEFINER` Lookup Functions (ADR 0006)

Certain authentication and enrollment workflows execute before an organization `org_id` / `TenantContext` is known (or operate across global identity tables). These lookups use tightly scoped `SECURITY DEFINER` functions owned by `aegis_migrator` (`BYPASSRLS`) with `SET search_path = pg_catalog, public`, `REVOKE ALL FROM PUBLIC`, and `GRANT EXECUTE TO aegis_app`:

- `aegis_consume_enrollment_token(p_token_hash BYTEA)` (`SET row_security = off`): atomically validates and increments `used_count` on `enrollment_tokens` during `AgentService.Enroll`, returning `(token_id, org_id, host_group_id)`.
- `aegis_lookup_user_memberships(p_user_id UUID)` (`SET row_security = off`): resolves `(org_id, org_slug, org_name, role, allowed_host_group_ids)` across `org_memberships` during login/OIDC callback before `TenantContext` is selected.
- `aegis_lookup_user_for_login(p_email TEXT)`: returns canonical user credentials and active status for local/OIDC authentication.
- `aegis_lookup_refresh_token(p_token_hash BYTEA)`: resolves refresh token metadata by SHA-256 hash prior to token rotation.
- `aegis_lookup_org_oidc_config(p_org_slug TEXT)`: resolves organization `id` and `oidc_config` by slug to initiate OIDC PKCE flows.

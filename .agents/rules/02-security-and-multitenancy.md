# Rule 02: Security & Multi-Tenancy Controls

Security and tenant isolation are day-one architectural invariants, not post-MVP hardening.

## 1. Multi-Tenancy & PostgreSQL Row-Level Security (RLS)

1. Every tenant-scoped table MUST have `org_id UUID NOT NULL REFERENCES organizations(id)`.
2. Every tenant-scoped table MUST run:
   - `ALTER TABLE <table> ENABLE ROW LEVEL SECURITY;`
   - `ALTER TABLE <table> FORCE ROW LEVEL SECURITY;`
   - Policy restricting `USING` and `WITH CHECK` to `org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid`.
3. Every Axum handler, Tonic handler, and NATS consumer handling tenant data MUST construct a typed `TenantContext { org_id, actor_id, role }` and acquire its database transaction through `packages/database::with_tenant_tx(&pool, &ctx, ...)`, which executes `SELECT set_config('app.current_org_id', $1, true)` inside the transaction.
4. The application DB role (`aegis_app`) MUST NOT have `SUPERUSER` or `BYPASSRLS`. Migrations run under a separate admin/migration role (`aegis_migrator`).
5. System-level operations (bootstrap, login lookup before org selection, certificate revocation check) must use narrowly scoped, explicitly named repository methods documented in code.

## 2. Transit Security & Agent mTLS

1. External HTTPS/REST/SSE traffic terminates TLS 1.3 at Nginx (in local prod-like and production compose/Helm) with HSTS, strict security headers, and rate limiting.
2. Agent <-> Backend gRPC uses `rustls` with TLS 1.3 mutual TLS (mTLS).
3. Only **one** gRPC RPC accepts clients without a client certificate: `AgentService.Enroll`.
   - `Enroll` requires a short-lived, single-use (or bounded-use), org-scoped enrollment token stored **hashed** (SHA-256) in `enrollment_tokens`.
   - The agent generates its private key locally (never leaves the host) and submits only a PKCS#10 CSR.
   - Internal CA signs a short-lived leaf cert embedding `agent_id` and `org_id` in SAN/SPIFFE URI (`spiffe://aegis.local/org/<org_id>/agent/<agent_id>`).
   - External PKI (`cert-manager`/Vault) is supported via a pluggable `CertificateIssuer` trait.
4. All other RPCs (`RenewCertificate`, `ControlStream`) MUST verify the peer mTLS certificate, confirm it is not revoked/expired, and bind `TenantContext` + `agent_id` from the certificate identity (never trusting payload `org_id` or `agent_id` claims).

## 3. Authentication & RBAC

1. **Hybrid Auth**:
   - Enterprise OIDC (Authorization Code + PKCE + state + nonce) via `openidconnect` crate.
   - Local fallback auth using **Argon2id** password hashing (`argon2` crate, never bcrypt/SHA for passwords) and short-lived EdDSA/ES256 JWT access tokens (15m) + rotating opaque refresh tokens stored hashed in PostgreSQL.
2. **Fixed Org Roles**: `owner`, `admin`, `operator`, `auditor`.
   - Authorization is enforced in Axum via typed extractors (e.g., `RequireRole<Admin>`, `RequireHostGroupScope`). Never check roles only in the frontend.
   - Every host-scoped read/write checks both `org_id` (enforced by RLS + query) and assigned `host_group_id` restrictions when present.
3. **SSE Authentication**: `/api/v1/events/stream` must authenticate the user session, scope events strictly to `ctx.org_id` (and host-group access), and subscribe only to `aegis.org.<org_id>.events.>`.

## 4. Automated Remediation Safety

1. **No arbitrary shell execution**: The agent only executes:
   - `oscap xccdf eval --remediate` referencing validated, signed/checksum-verified SCAP profiles and rule IDs.
   - Explicit allowlisted built-in Rust fixer modules registered by immutable ID.
2. **Approval workflow**:
   - `operator`, `admin`, or `owner` creates a `remediation_requests` row (optionally dry-run first).
   - Approval records `approved_by`, `approved_at`, canonical payload digest, and rejects self-approval when org policy requires two-person review.
3. **Cryptographic signing**:
   - The backend signs the canonical remediation command JSON/Protobuf bytes with an **Ed25519** signing key.
   - The agent embeds/pins the org or server verification public key and rejects any unsigned, tampered, expired, or replayed (`nonce`/`request_id`) command.
4. **Auditability**: Every enrollment, token creation, policy change, scan trigger, remediation request, approval, execution, and auth failure writes an append-only row to `audit_logs`.

## 5. Input Validation & Secret Hygiene

1. All Axum request structs derive `validator::Validate` (lengths, regexes, ranges, enums) and reject invalid payloads with `422 Unprocessable Entity` before business logic runs.
2. All Next.js forms validate with `zod` + `react-hook-form`.
3. Never log secrets, private keys, JWTs, refresh tokens, enrollment tokens, or raw OIDC codes.
4. Never commit `.env`, `*.pem`, `*.key`, `*.crt`, or hardcoded fallback secrets. Production startup must fail fast if required secret env vars are missing.

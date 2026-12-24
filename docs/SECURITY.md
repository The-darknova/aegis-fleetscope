# Aegis FleetScope v3.0 - Security Model

## 1. Trust Boundaries & Threat Model

| Boundary | Threat | Primary Control |
| :--- | :--- | :--- |
| Browser -> Nginx -> Axum | Credential theft, MITM, injection, CSRF | TLS 1.3 only, HSTS, strict CSP/headers, rate limits, Argon2id/OIDC PKCE, `validator` DTOs |
| Agent -> Tonic gRPC | Spoofed agent, MITM, stolen enroll token | TLS 1.3 mTLS (`rustls`), CSR-only enrollment, SHA-256 hashed short-lived join tokens, SPIFFE SAN identity binding |
| Control Plane -> Host Execution | Remote Code Execution (RCE) if backend compromised | Zero arbitrary shell execution, Ed25519 signed canonical payloads, replay nonce, expiry, allowlisted fixers, human approval |
| Tenant A -> Tenant B | Cross-tenant data leak / IDOR | Mandatory `org_id` + `FORCE ROW LEVEL SECURITY` in Postgres, `TenantContext` transaction-local `set_config`, `aegis_migrator` (`BYPASSRLS`) `SECURITY DEFINER` pre-tenant lookups (`SET search_path = pg_catalog, public`, `SET row_security = off` where needed; `aegis_app` stays `NOBYPASSRLS`), org-scoped NATS subjects |
| Supply Chain / Dependencies | Vulnerable crates/packages | `cargo audit`, Trivy repo/image scans, pinned lockfiles (`Cargo.lock`, `pnpm-lock.yaml`), reproducible builds |

---

## 2. PKI & Agent mTLS Lifecycle

1. **Certificate Format**:
   - TLS 1.3 only (`rustls`).
   - Leaf cert SAN includes URI: `spiffe://aegis.local/org/<org_id>/agent/<agent_id>`.
   - Short default lifetime: **7 days** (configurable); agents auto-renew at **70% elapsed**.
2. **Pluggable Issuer (`CertificateIssuer` trait)**:
   - `InternalCaIssuer`: signs PKCS#10 CSRs directly with a CA key stored outside git (env/file/secret mount).
   - `ExternalPkiIssuer`: supports external PKI / `cert-manager` / HashiCorp Vault deployments. Agents can also run with pre-provisioned certs (`enrollment_mode = external`).
3. **Revocation**:
   - Revoking an agent sets `agents.status = 'revoked'` and populates `agent_certificates.revoked_at`.
   - Tonic checks certificate serial/fingerprint status on `ControlStream` connect and `RenewCertificate`, and immediately drops active streams for revoked agents.

---

## 3. Hybrid Authentication

### Enterprise OIDC
- Standard Authorization Code flow with **PKCE (`S256`)**, cryptographic `state`, and `nonce`.
- Supports Keycloak, Okta, Authentik, Microsoft Entra ID, and any OIDC-compliant provider.
- IdP group/claim mapping assigns one of the 4 fixed org roles.

### Local Auth Fallback
- Passwords hashed with **Argon2id** (per-user random salt, memory-hard parameters).
- Access token: short-lived JWT (**15 minutes**), signed with EdDSA (Ed25519).
- Refresh token: opaque 256-bit random token stored as SHA-256 hash in `refresh_tokens`, rotated on every use with `family_id` reuse detection (reusing a rotated token revokes the entire family).

---

## 4. RBAC Permission Matrix

| Capability | `owner` | `admin` | `operator` | `auditor` |
| :--- | :---: | :---: | :---: | :---: |
| View fleet, scans, findings, history, SSE | Yes | Yes | Yes | Yes |
| View audit logs | Yes | Yes | No (org) / scoped | Yes |
| Trigger on-demand scan | Yes | Yes | Yes (scoped) | No |
| Reassign agent host group | Yes | Yes | Yes (scoped) | No |
| Request remediation (dry-run or apply) | Yes | Yes | Yes (scoped) | No |
| Approve / reject & sign remediation | Yes | Yes | No | No |
| Create/manage policies | Yes | Yes | No | No |
| Mint/revoke enrollment tokens | Yes | Yes | No | No |
| Revoke agent certificates | Yes | Yes | No | No |
| Manage host groups | Yes | Yes | No | No |
| Manage org members (up to `admin`) | Yes | Yes | No | No |
| Grant/revoke `owner` & edit org/OIDC config | Yes | No | No | No |

*`scoped` = restricted to `org_memberships.allowed_host_group_ids` when non-empty.*

---

## 5. Remediation Signing & Verification

Canonical payload signed with Ed25519:

```text
version || org_id || agent_id || remediation_request_id || kind || target_ref || dry_run || nonce || expires_at_rfc3339
```

Agent verification checklist (all must pass before executing anything):
1. `signing_key_id` exists in agent's trusted public key set.
2. Ed25519 signature verifies over exact `canonical_payload` bytes.
3. `org_id` and `agent_id` match the agent's enrolled certificate identity.
4. `now < expires_at_rfc3339` (strict clock window; default TTL 15m).
5. `nonce` has never been executed before (persisted locally in agent state file).
6. `kind` is `'oscap_rule'` or `'builtin_fixer'`, and `target_ref` passes strict regex/allowlist lookup.

---

## 6. Secrets & Operational Hardening

- Fail-fast startup: backend panics/exits non-zero if `JWT_PRIVATE_KEY`, `REMEDIATION_SIGNING_KEY`, `DATABASE_URL`, or CA key config is missing or insecure outside `AEGIS_ENV=dev`.
- All scanner invocations use discrete process args (`tokio::process::Command`), never shells.
- Audit log table (`audit_logs`) is append-only for `aegis_app`.
- Private keys written by the agent use POSIX mode `0600` inside a `0700` directory.

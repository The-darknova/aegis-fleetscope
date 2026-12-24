# ADR 0003: Built-in CSR mTLS Enrollment with Pluggable External PKI

- **Status**: Accepted
- **Date**: 2026-12-24

## Context

FleetScope agents run on sensitive Linux hosts and Kubernetes nodes. Pre-provisioning static TLS certificates everywhere creates heavy operator friction, while some enterprise environments mandate integrating with `cert-manager` or HashiCorp Vault.

## Decision

Implement TLS 1.3 mutual TLS (`rustls`) using a pluggable `CertificateIssuer` trait:
1. **Default (`InternalCaIssuer`)**: Admin mints a short-lived, hashed, org-scoped enrollment token. Agent generates its keypair locally, submits a PKCS#10 CSR over TLS 1.3 to `AgentService.Enroll`, receives a short-lived signed leaf cert (default 7 days) embedding `spiffe://aegis.local/org/<org_id>/agent/<agent_id>`, and auto-renews via `RenewCertificate` at 70% elapsed.
2. **Enterprise (`ExternalPkiIssuer`)**: Supports pre-provisioned certificates issued externally by `cert-manager`/Vault.

## Consequences

- Agent private keys never leave endpoints.
- Zero external dependencies required for self-hosted/local dev deployments (`make dev-up` generates dev CA automatically).
- Enterprise operators can swap in existing corporate PKI without changing agent runtime logic.

# ADR 0005: Human-Approved, Signed, Non-Shell Automated Remediation

- **Status**: Accepted
- **Date**: 2026-12-24

## Context

Supporting automated remediation makes FleetScope dramatically more actionable, but giving a central control plane arbitrary shell execution across every Linux host in an enterprise creates a catastrophic blast radius if the backend or an account is compromised.

## Decision

Design remediation with strict defense-in-depth:
1. **No arbitrary shell commands**: Agents only run `oscap xccdf eval --remediate` against validated profiles/rules or compiled-in allowlisted Rust fixer modules.
2. **Human approval & optional two-person rule**: Remediation requests require explicit approval from `admin` or `owner`, with dry-run mode supported first.
3. **Ed25519 cryptographic signing**: The backend signs the canonical remediation command with a `kid`-versioned Ed25519 key; agents verify signature, `org_id`/`agent_id` binding, expiry, and replay-protection nonce locally before execution.
4. **Append-only audit trail**: Every request, approval, rejection, and execution writes to `audit_logs` (no `UPDATE`/`DELETE` privilege for `aegis_app`).

## Consequences

- Compromising a single operator account or injecting a DB row cannot execute arbitrary commands on endpoints.
- Complete compliance audit trail suitable for SOC 2, ISO 27001, and regulated environments.
- Adding a new custom fixer requires shipping/updating a signed allowlisted Rust fixer module rather than pushing ad-hoc bash scripts.

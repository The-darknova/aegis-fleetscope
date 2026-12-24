# ADR 0002: Shared-Schema Multi-Tenancy with PostgreSQL RLS

- **Status**: Accepted
- **Date**: 2026-12-24

## Context

FleetScope must support strict organization/tenant isolation from day one without the operational overhead of provisioning separate databases per tenant. Relying solely on manual `WHERE org_id = $1` clauses in application SQL invites accidental cross-tenant data leaks.

## Decision

Adopt a shared schema with `org_id UUID NOT NULL` on every tenant-scoped table, enforced by:
1. `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` on every tenant-scoped table.
2. Policies checking `org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid`.
3. A dedicated runtime role `aegis_app` with `NOBYPASSRLS`.
4. A mandatory Rust helper `with_tenant_tx(&pool, &TenantContext, ...)` that runs `SELECT set_config('app.current_org_id', $1, true)` inside every transaction.

## Consequences

- Defense-in-depth: a forgotten `WHERE` clause cannot leak another tenant's rows.
- Transaction-local `set_config` prevents tenant leakage across pooled SQLx connections.
- TimescaleDB hypertables and policies must include `org_id` and be tested with negative RLS isolation tests in CI.

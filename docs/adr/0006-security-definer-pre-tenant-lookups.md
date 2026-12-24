# ADR 0006: SECURITY DEFINER Pre-Tenant Lookups

- **Status**: Accepted
- **Date**: 2026-12-24

## Context

All 13 tenant-scoped tables enforce `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` with policies requiring `app.current_org_id` to be set. However, two classes of operations execute before an `org_id` is known to the request handler:

1. **Agent Enrollment (`AgentService.Enroll`)**: The backend receives an enrollment token hash and must atomically validate and consume it inside `enrollment_tokens` to discover `org_id` and `host_group_id` without TOCTOU races.
2. **User Authentication & Session Bootstrap**: Login, OIDC callback, and refresh token rotation need to look up user records, org memberships (`org_memberships`), refresh token hashes, and org OIDC config before a `TenantContext` is established.

Granting `BYPASSRLS` to `aegis_app` or weakening RLS policies on `enrollment_tokens` and `org_memberships` would defeat tenant isolation across all queries.

## Decision

Keep `aegis_app` strictly `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`, grant `BYPASSRLS` to `aegis_migrator` (the schema and function owner, never used by runtime request handlers), and expose five narrowly scoped `SECURITY DEFINER` SQL functions owned by `aegis_migrator`:

- `aegis_consume_enrollment_token(p_token_hash BYTEA)` (with `SET row_security = off`)
- `aegis_lookup_user_memberships(p_user_id UUID)` (with `SET row_security = off`)
- `aegis_lookup_user_for_login(p_email TEXT)`
- `aegis_lookup_refresh_token(p_token_hash BYTEA)`
- `aegis_lookup_org_oidc_config(p_org_slug TEXT)`

In PostgreSQL, `FORCE ROW LEVEL SECURITY` applies even to the table owner unless the owner holds `BYPASSRLS`. Setting `row_security = off` on the two `SECURITY DEFINER` functions that read/update `FORCE RLS` tables (`enrollment_tokens`, `org_memberships`) allows pre-tenant execution under `aegis_migrator` authority while `aegis_app` remains strictly constrained by `NOBYPASSRLS`.

Every function enforces:
1. `SET search_path = pg_catalog, public` to prevent search-path hijacking.
2. `REVOKE ALL FROM PUBLIC` and `GRANT EXECUTE TO aegis_app`.
3. Minimal column projection and single-purpose predicates (no arbitrary query parameters or dynamic SQL).

## Consequences

- `aegis_app` never holds `BYPASSRLS` and cannot perform ad-hoc cross-tenant reads or writes.
- Enrollment token consumption is atomic (`UPDATE ... WHERE ... RETURNING`), preventing single-use token replay races.
- All post-authentication and post-mTLS operations still derive `org_id` from the verified token/SPIFFE URI and execute inside `with_tenant_tx`.

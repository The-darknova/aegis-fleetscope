# ADR 0007: Prioritize Forced RLS Over TimescaleDB Native Compression on scan_results

- **Status**: Accepted
- **Date**: 2026-12-24

## Context

`scan_results` is a TimescaleDB hypertable partitioned by `scanned_at` (7-day chunks) and is also a tenant-scoped table subject to ADR 0002 (`ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`).

When applying `ALTER TABLE scan_results SET (timescaledb.compress, ...)` alongside `ENABLE ROW LEVEL SECURITY`, TimescaleDB 2.17 on PostgreSQL 16 rejects the operation with:

`ERROR: compression cannot be used on table with row security`

## Decision

Keep `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, the `tenant_isolation_scan_results` policy, and `add_retention_policy('scan_results', INTERVAL '365 days')` on `scan_results`, and omit `timescaledb.compress` / `add_compression_policy` on the live `scan_results` hypertable.

## Consequences

- Defense-in-depth PostgreSQL RLS isolation holds uniformly across all 13 tenant-scoped tables, including `scan_results`.
- Automatic 7-day chunk partitioning and 365-day retention policies remain active on `scan_results`.
- If cold-tier columnar compression is required later at scale, aged chunks older than 30 days should be archived into a separate retention-managed table or object store via a background job rather than disabling RLS on live tenant queries.

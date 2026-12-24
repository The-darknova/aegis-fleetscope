use std::sync::Arc;
use std::time::Duration;

use aegis_database::{
    app_pool, migrate, migrator_pool, with_tenant_tx, DatabaseError, OrgRole, PgPool, TenantContext,
};
use chrono::{Duration as ChronoDuration, Utc};
use sqlx::{Postgres, Transaction};
use testcontainers::core::ContainerAsync;
use testcontainers::runners::AsyncRunner;
use testcontainers::ImageExt;
use testcontainers_modules::postgres::Postgres as PostgresImage;
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use uuid::Uuid;

const INIT_ROLES_SQL: &str = include_str!("../../../deploy/compose/init-roles.sql");

const TENANT_TABLES: [&str; 13] = [
    "org_memberships",
    "host_groups",
    "enrollment_tokens",
    "agents",
    "agent_certificates",
    "policies",
    "scan_jobs",
    "scan_results",
    "compliance_findings",
    "vulnerability_findings",
    "remediation_requests",
    "remediation_executions",
    "audit_logs",
];

#[derive(Clone, Copy)]
struct SeedIds {
    org_a: Uuid,
    org_b: Uuid,
    user_a: Uuid,
    user_b: Uuid,
    membership_a: Uuid,
    host_group_a: Uuid,
    token_a: Uuid,
    agent_a: Uuid,
    cert_a: Uuid,
    policy_a: Uuid,
    scan_job_a: Uuid,
    scan_result_a1: Uuid,
    scan_result_a2: Uuid,
    compliance_a: Uuid,
    vuln_a: Uuid,
    remediation_req_a: Uuid,
    remediation_exec_a: Uuid,
    audit_a: Uuid,
}

async fn wait_for_pool(url: &str, max_conns: u32, is_migrator: bool) -> PgPool {
    let mut last_err = None;
    for _ in 0..60 {
        let attempt = if is_migrator {
            migrator_pool(url).await
        } else {
            app_pool(url, max_conns).await
        };
        match attempt {
            Ok(pool) => {
                if sqlx::query_scalar::<_, i32>("SELECT 1")
                    .fetch_one(&pool)
                    .await
                    .is_ok()
                {
                    return pool;
                }
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!(
        "timed out waiting for PostgreSQL pool (is_migrator={is_migrator}): {:?}",
        last_err
    );
}

async fn start_timescaledb() -> (ContainerAsync<PostgresImage>, PgPool, PgPool, String) {
    let container = PostgresImage::default()
        .with_db_name("aegis_fleetscope")
        .with_user("postgres")
        .with_password("postgres_dev")
        .with_init_sql(INIT_ROLES_SQL.as_bytes().to_vec())
        .with_name("timescale/timescaledb")
        .with_tag("2.17.2-pg16")
        .start()
        .await
        .expect("start timescaledb container");

    let host = container.get_host().await.expect("container host");
    let port = container
        .get_host_port_ipv4(5432)
        .await
        .expect("container postgres port");

    let migrator_url =
        format!("postgres://aegis_migrator:aegis_migrator_dev@{host}:{port}/aegis_fleetscope");
    let app_url = format!("postgres://aegis_app:aegis_app_dev@{host}:{port}/aegis_fleetscope");

    let migrator = wait_for_pool(&migrator_url, 5, true).await;
    migrate(&migrator)
        .await
        .expect("apply migrations as aegis_migrator");

    // max_connections = 1 guarantees pooled connection reuse checks hit the exact same session.
    let app = wait_for_pool(&app_url, 1, false).await;

    (container, migrator, app, app_url)
}

fn assert_pg_sqlstate(err: DatabaseError, expected_code: &str, context: &str) {
    match err {
        DatabaseError::Sqlx(sqlx::Error::Database(db_err)) => {
            let code = db_err.code().map(|c| c.into_owned()).unwrap_or_default();
            assert_eq!(
                code,
                expected_code,
                "{context}: expected SQLSTATE {expected_code}, got {code} ({})",
                db_err.message()
            );
        }
        other => panic!("{context}: expected database error {expected_code}, got {other:?}"),
    }
}

async fn count_table_in_tx(tx: &mut Transaction<'_, Postgres>, table: &str) -> i64 {
    let query = match table {
        "org_memberships" => "SELECT COUNT(*) FROM org_memberships",
        "host_groups" => "SELECT COUNT(*) FROM host_groups",
        "enrollment_tokens" => "SELECT COUNT(*) FROM enrollment_tokens",
        "agents" => "SELECT COUNT(*) FROM agents",
        "agent_certificates" => "SELECT COUNT(*) FROM agent_certificates",
        "policies" => "SELECT COUNT(*) FROM policies",
        "scan_jobs" => "SELECT COUNT(*) FROM scan_jobs",
        "scan_results" => "SELECT COUNT(*) FROM scan_results",
        "compliance_findings" => "SELECT COUNT(*) FROM compliance_findings",
        "vulnerability_findings" => "SELECT COUNT(*) FROM vulnerability_findings",
        "remediation_requests" => "SELECT COUNT(*) FROM remediation_requests",
        "remediation_executions" => "SELECT COUNT(*) FROM remediation_executions",
        "audit_logs" => "SELECT COUNT(*) FROM audit_logs",
        other => panic!("unexpected table {other}"),
    };
    sqlx::query_scalar::<_, i64>(query)
        .fetch_one(&mut **tx)
        .await
        .unwrap_or_else(|e| panic!("count {table} in tx failed: {e}"))
}

async fn count_table_on_pool(pool: &PgPool, table: &str) -> i64 {
    let query = match table {
        "org_memberships" => "SELECT COUNT(*) FROM org_memberships",
        "host_groups" => "SELECT COUNT(*) FROM host_groups",
        "enrollment_tokens" => "SELECT COUNT(*) FROM enrollment_tokens",
        "agents" => "SELECT COUNT(*) FROM agents",
        "agent_certificates" => "SELECT COUNT(*) FROM agent_certificates",
        "policies" => "SELECT COUNT(*) FROM policies",
        "scan_jobs" => "SELECT COUNT(*) FROM scan_jobs",
        "scan_results" => "SELECT COUNT(*) FROM scan_results",
        "compliance_findings" => "SELECT COUNT(*) FROM compliance_findings",
        "vulnerability_findings" => "SELECT COUNT(*) FROM vulnerability_findings",
        "remediation_requests" => "SELECT COUNT(*) FROM remediation_requests",
        "remediation_executions" => "SELECT COUNT(*) FROM remediation_executions",
        "audit_logs" => "SELECT COUNT(*) FROM audit_logs",
        other => panic!("unexpected table {other}"),
    };
    sqlx::query_scalar::<_, i64>(query)
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("count {table} on pool failed: {e}"))
}

async fn insert_org_a_rows(
    tx: &mut Transaction<'_, Postgres>,
    ids: &SeedIds,
) -> Result<(), DatabaseError> {
    let now = Utc::now();
    let older = now - ChronoDuration::days(14);

    sqlx::query(
        "INSERT INTO org_memberships (id, org_id, user_id, role) VALUES ($1, $2, $3, 'owner')",
    )
    .bind(ids.membership_a)
    .bind(ids.org_a)
    .bind(ids.user_a)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "INSERT INTO host_groups (id, org_id, name, description) VALUES ($1, $2, 'prod-linux', 'Production hosts')",
    )
    .bind(ids.host_group_a)
    .bind(ids.org_a)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "INSERT INTO enrollment_tokens (id, org_id, host_group_id, label, token_hash, max_uses, expires_at, created_by)
         VALUES ($1, $2, $3, 'bootstrap', $4, 5, $5, $6)",
    )
    .bind(ids.token_a)
    .bind(ids.org_a)
    .bind(ids.host_group_a)
    .bind(vec![1_u8; 32])
    .bind(now + ChronoDuration::hours(24))
    .bind(ids.user_a)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "INSERT INTO agents (id, org_id, host_group_id, hostname, kind, os_name, status)
         VALUES ($1, $2, $3, 'node-a1.internal', 'linux_host', 'ubuntu', 'online')",
    )
    .bind(ids.agent_a)
    .bind(ids.org_a)
    .bind(ids.host_group_a)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "INSERT INTO agent_certificates (id, org_id, agent_id, serial_hex, fingerprint_sha256, issuer_kind, not_before, not_after)
         VALUES ($1, $2, $3, '00aa01', $4, 'internal_ca', $5, $6)",
    )
    .bind(ids.cert_a)
    .bind(ids.org_a)
    .bind(ids.agent_a)
    .bind(vec![2_u8; 32])
    .bind(now - ChronoDuration::hours(1))
    .bind(now + ChronoDuration::days(30))
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "INSERT INTO policies (id, org_id, name, engine, target_type, profile_id, content_ref)
         VALUES ($1, $2, 'cis-l1', 'openscap', 'host', 'xccdf_org.ssgproject.content_profile_cis', '/usr/share/xml/scap/ssg.xml')",
    )
    .bind(ids.policy_a)
    .bind(ids.org_a)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "INSERT INTO scan_jobs (id, org_id, agent_id, policy_id, engine, status, triggered_by)
         VALUES ($1, $2, $3, $4, 'openscap', 'completed', $5)",
    )
    .bind(ids.scan_job_a)
    .bind(ids.org_a)
    .bind(ids.agent_a)
    .bind(ids.policy_a)
    .bind(ids.user_a)
    .execute(&mut **tx)
    .await?;

    // Insert two rows across distinct 7-day TimescaleDB hypertable chunks.
    for (scan_id, ts, hash) in [
        (ids.scan_result_a1, older, "a".repeat(64)),
        (ids.scan_result_a2, now, "b".repeat(64)),
    ] {
        sqlx::query(
            "INSERT INTO scan_results (id, scanned_at, org_id, agent_id, scan_job_id, policy_id, engine, score, payload_sha256)
             VALUES ($1, $2, $3, $4, $5, $6, 'openscap', 92.5, $7)",
        )
        .bind(scan_id)
        .bind(ts)
        .bind(ids.org_a)
        .bind(ids.agent_a)
        .bind(ids.scan_job_a)
        .bind(ids.policy_a)
        .bind(hash)
        .execute(&mut **tx)
        .await?;
    }

    sqlx::query(
        "INSERT INTO compliance_findings (id, org_id, scan_result_id, scanned_at, agent_id, policy_id, rule_id, title, severity, result, drift_state)
         VALUES ($1, $2, $3, $4, $5, $6, 'xccdf_rule_1', 'Disable root SSH login', 'high', 'fail', 'new')",
    )
    .bind(ids.compliance_a)
    .bind(ids.org_a)
    .bind(ids.scan_result_a2)
    .bind(now)
    .bind(ids.agent_a)
    .bind(ids.policy_a)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "INSERT INTO vulnerability_findings (id, org_id, scan_result_id, scanned_at, agent_id, vuln_id, finding_kind, target, severity, drift_state)
         VALUES ($1, $2, $3, $4, $5, 'CVE-2025-0001', 'vulnerability', 'openssl', 'critical', 'new')",
    )
    .bind(ids.vuln_a)
    .bind(ids.org_a)
    .bind(ids.scan_result_a2)
    .bind(now)
    .bind(ids.agent_a)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "INSERT INTO remediation_requests (id, org_id, agent_id, kind, target_ref, dry_run, status, requested_by, payload_digest, nonce, expires_at)
         VALUES ($1, $2, $3, 'builtin_fixer', 'sshd.permit_root_login_no', true, 'pending_approval', $4, $5, $6, $7)",
    )
    .bind(ids.remediation_req_a)
    .bind(ids.org_a)
    .bind(ids.agent_a)
    .bind(ids.user_a)
    .bind(vec![3_u8; 32])
    .bind(Uuid::new_v4())
    .bind(now + ChronoDuration::minutes(15))
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "INSERT INTO remediation_executions (id, org_id, remediation_request_id, agent_id, dry_run, exit_code, changed, output_summary, output_sha256, started_at, completed_at)
         VALUES ($1, $2, $3, $4, true, 0, false, 'dry-run ok', $5, $6, $7)",
    )
    .bind(ids.remediation_exec_a)
    .bind(ids.org_a)
    .bind(ids.remediation_req_a)
    .bind(ids.agent_a)
    .bind("c".repeat(64))
    .bind(now - ChronoDuration::seconds(5))
    .bind(now)
    .execute(&mut **tx)
    .await?;

    sqlx::query(
        "INSERT INTO audit_logs (id, org_id, actor_type, actor_id, action, resource_type, resource_id, outcome)
         VALUES ($1, $2, 'user', $3, 'remediation.requested', 'remediation_request', $4, 'success')",
    )
    .bind(ids.audit_a)
    .bind(ids.org_a)
    .bind(ids.user_a)
    .bind(ids.remediation_req_a.to_string())
    .execute(&mut **tx)
    .await?;

    Ok(())
}

async fn attempt_forged_insert(
    tx: &mut Transaction<'_, Postgres>,
    table: &str,
    ids: &SeedIds,
) -> Result<(), DatabaseError> {
    let now = Utc::now();
    let fresh_id = Uuid::new_v4();
    match table {
        "org_memberships" => {
            sqlx::query(
                "INSERT INTO org_memberships (id, org_id, user_id, role) VALUES ($1, $2, $3, 'admin')",
            )
            .bind(fresh_id)
            .bind(ids.org_a)
            .bind(ids.user_b)
            .execute(&mut **tx)
            .await?;
        }
        "host_groups" => {
            sqlx::query(
                "INSERT INTO host_groups (id, org_id, name) VALUES ($1, $2, 'forged-group')",
            )
            .bind(fresh_id)
            .bind(ids.org_a)
            .execute(&mut **tx)
            .await?;
        }
        "enrollment_tokens" => {
            sqlx::query(
                "INSERT INTO enrollment_tokens (id, org_id, label, token_hash, max_uses, expires_at, created_by)
                 VALUES ($1, $2, 'forged', $3, 1, $4, $5)",
            )
            .bind(fresh_id)
            .bind(ids.org_a)
            .bind(vec![9_u8; 32])
            .bind(now + ChronoDuration::hours(1))
            .bind(ids.user_b)
            .execute(&mut **tx)
            .await?;
        }
        "agents" => {
            sqlx::query(
                "INSERT INTO agents (id, org_id, hostname, kind, status) VALUES ($1, $2, 'rogue', 'linux_host', 'online')",
            )
            .bind(fresh_id)
            .bind(ids.org_a)
            .execute(&mut **tx)
            .await?;
        }
        "agent_certificates" => {
            sqlx::query(
                "INSERT INTO agent_certificates (id, org_id, agent_id, serial_hex, fingerprint_sha256, issuer_kind, not_before, not_after)
                 VALUES ($1, $2, $3, 'ff9999', $4, 'internal_ca', $5, $6)",
            )
            .bind(fresh_id)
            .bind(ids.org_a)
            .bind(ids.agent_a)
            .bind(vec![8_u8; 32])
            .bind(now)
            .bind(now + ChronoDuration::days(1))
            .execute(&mut **tx)
            .await?;
        }
        "policies" => {
            sqlx::query(
                "INSERT INTO policies (id, org_id, name, engine, target_type, profile_id, content_ref)
                 VALUES ($1, $2, 'forged-policy', 'trivy', 'filesystem', 'default', '/tmp')",
            )
            .bind(fresh_id)
            .bind(ids.org_a)
            .execute(&mut **tx)
            .await?;
        }
        "scan_jobs" => {
            sqlx::query(
                "INSERT INTO scan_jobs (id, org_id, agent_id, policy_id, engine, status)
                 VALUES ($1, $2, $3, $4, 'openscap', 'queued')",
            )
            .bind(fresh_id)
            .bind(ids.org_a)
            .bind(ids.agent_a)
            .bind(ids.policy_a)
            .execute(&mut **tx)
            .await?;
        }
        "scan_results" => {
            sqlx::query(
                "INSERT INTO scan_results (id, scanned_at, org_id, agent_id, scan_job_id, policy_id, engine, payload_sha256)
                 VALUES ($1, $2, $3, $4, $5, $6, 'openscap', $7)",
            )
            .bind(fresh_id)
            .bind(now)
            .bind(ids.org_a)
            .bind(ids.agent_a)
            .bind(ids.scan_job_a)
            .bind(ids.policy_a)
            .bind("d".repeat(64))
            .execute(&mut **tx)
            .await?;
        }
        "compliance_findings" => {
            sqlx::query(
                "INSERT INTO compliance_findings (id, org_id, scan_result_id, scanned_at, agent_id, policy_id, rule_id, title, severity, result, drift_state)
                 VALUES ($1, $2, $3, $4, $5, $6, 'forged_rule', 'Forged', 'low', 'pass', 'new')",
            )
            .bind(fresh_id)
            .bind(ids.org_a)
            .bind(ids.scan_result_a2)
            .bind(now)
            .bind(ids.agent_a)
            .bind(ids.policy_a)
            .execute(&mut **tx)
            .await?;
        }
        "vulnerability_findings" => {
            sqlx::query(
                "INSERT INTO vulnerability_findings (id, org_id, scan_result_id, scanned_at, agent_id, vuln_id, finding_kind, target, severity, drift_state)
                 VALUES ($1, $2, $3, $4, $5, 'CVE-9999-0001', 'vulnerability', 'libc', 'low', 'new')",
            )
            .bind(fresh_id)
            .bind(ids.org_a)
            .bind(ids.scan_result_a2)
            .bind(now)
            .bind(ids.agent_a)
            .execute(&mut **tx)
            .await?;
        }
        "remediation_requests" => {
            sqlx::query(
                "INSERT INTO remediation_requests (id, org_id, agent_id, kind, target_ref, status, requested_by, payload_digest, nonce, expires_at)
                 VALUES ($1, $2, $3, 'builtin_fixer', 'sshd.permit_root_login_no', 'pending_approval', $4, $5, $6, $7)",
            )
            .bind(fresh_id)
            .bind(ids.org_a)
            .bind(ids.agent_a)
            .bind(ids.user_b)
            .bind(vec![7_u8; 32])
            .bind(Uuid::new_v4())
            .bind(now + ChronoDuration::minutes(10))
            .execute(&mut **tx)
            .await?;
        }
        "remediation_executions" => {
            sqlx::query(
                "INSERT INTO remediation_executions (id, org_id, remediation_request_id, agent_id, dry_run, exit_code, changed, output_sha256, started_at, completed_at)
                 VALUES ($1, $2, $3, $4, true, 0, false, $5, $6, $7)",
            )
            .bind(fresh_id)
            .bind(ids.org_a)
            .bind(ids.remediation_req_a)
            .bind(ids.agent_a)
            .bind("e".repeat(64))
            .bind(now)
            .bind(now)
            .execute(&mut **tx)
            .await?;
        }
        "audit_logs" => {
            sqlx::query(
                "INSERT INTO audit_logs (id, org_id, actor_type, actor_id, action, resource_type, resource_id, outcome)
                 VALUES ($1, $2, 'user', $3, 'forged.event', 'agent', 'none', 'denied')",
            )
            .bind(fresh_id)
            .bind(ids.org_a)
            .bind(ids.user_b)
            .execute(&mut **tx)
            .await?;
        }
        other => panic!("unexpected table {other}"),
    }
    Ok(())
}

async fn attempt_cross_tenant_update_and_delete(
    tx: &mut Transaction<'_, Postgres>,
    table: &str,
    ids: &SeedIds,
) -> (u64, u64) {
    let updated = match table {
        "org_memberships" => {
            sqlx::query("UPDATE org_memberships SET role = 'auditor' WHERE id = $1")
                .bind(ids.membership_a)
                .execute(&mut **tx)
                .await
                .expect("update org_memberships")
                .rows_affected()
        }
        "host_groups" => sqlx::query("UPDATE host_groups SET name = 'pwned' WHERE id = $1")
            .bind(ids.host_group_a)
            .execute(&mut **tx)
            .await
            .expect("update host_groups")
            .rows_affected(),
        "enrollment_tokens" => {
            sqlx::query("UPDATE enrollment_tokens SET label = 'pwned' WHERE id = $1")
                .bind(ids.token_a)
                .execute(&mut **tx)
                .await
                .expect("update enrollment_tokens")
                .rows_affected()
        }
        "agents" => sqlx::query("UPDATE agents SET status = 'revoked' WHERE id = $1")
            .bind(ids.agent_a)
            .execute(&mut **tx)
            .await
            .expect("update agents")
            .rows_affected(),
        "agent_certificates" => {
            sqlx::query("UPDATE agent_certificates SET revocation_reason = 'pwned' WHERE id = $1")
                .bind(ids.cert_a)
                .execute(&mut **tx)
                .await
                .expect("update agent_certificates")
                .rows_affected()
        }
        "policies" => sqlx::query("UPDATE policies SET is_enabled = false WHERE id = $1")
            .bind(ids.policy_a)
            .execute(&mut **tx)
            .await
            .expect("update policies")
            .rows_affected(),
        "scan_jobs" => sqlx::query("UPDATE scan_jobs SET status = 'cancelled' WHERE id = $1")
            .bind(ids.scan_job_a)
            .execute(&mut **tx)
            .await
            .expect("update scan_jobs")
            .rows_affected(),
        "scan_results" => sqlx::query("UPDATE scan_results SET score = 0.0 WHERE id = $1")
            .bind(ids.scan_result_a2)
            .execute(&mut **tx)
            .await
            .expect("update scan_results")
            .rows_affected(),
        "compliance_findings" => {
            sqlx::query("UPDATE compliance_findings SET result = 'pass' WHERE id = $1")
                .bind(ids.compliance_a)
                .execute(&mut **tx)
                .await
                .expect("update compliance_findings")
                .rows_affected()
        }
        "vulnerability_findings" => {
            sqlx::query("UPDATE vulnerability_findings SET severity = 'low' WHERE id = $1")
                .bind(ids.vuln_a)
                .execute(&mut **tx)
                .await
                .expect("update vulnerability_findings")
                .rows_affected()
        }
        "remediation_requests" => {
            sqlx::query("UPDATE remediation_requests SET status = 'rejected' WHERE id = $1")
                .bind(ids.remediation_req_a)
                .execute(&mut **tx)
                .await
                .expect("update remediation_requests")
                .rows_affected()
        }
        "remediation_executions" => {
            sqlx::query("UPDATE remediation_executions SET exit_code = 99 WHERE id = $1")
                .bind(ids.remediation_exec_a)
                .execute(&mut **tx)
                .await
                .expect("update remediation_executions")
                .rows_affected()
        }
        other => panic!("unexpected mutable table {other}"),
    };

    let deleted = match table {
        "org_memberships" => sqlx::query("DELETE FROM org_memberships WHERE id = $1")
            .bind(ids.membership_a)
            .execute(&mut **tx)
            .await
            .expect("delete org_memberships")
            .rows_affected(),
        "host_groups" => sqlx::query("DELETE FROM host_groups WHERE id = $1")
            .bind(ids.host_group_a)
            .execute(&mut **tx)
            .await
            .expect("delete host_groups")
            .rows_affected(),
        "enrollment_tokens" => sqlx::query("DELETE FROM enrollment_tokens WHERE id = $1")
            .bind(ids.token_a)
            .execute(&mut **tx)
            .await
            .expect("delete enrollment_tokens")
            .rows_affected(),
        "agents" => sqlx::query("DELETE FROM agents WHERE id = $1")
            .bind(ids.agent_a)
            .execute(&mut **tx)
            .await
            .expect("delete agents")
            .rows_affected(),
        "agent_certificates" => sqlx::query("DELETE FROM agent_certificates WHERE id = $1")
            .bind(ids.cert_a)
            .execute(&mut **tx)
            .await
            .expect("delete agent_certificates")
            .rows_affected(),
        "policies" => sqlx::query("DELETE FROM policies WHERE id = $1")
            .bind(ids.policy_a)
            .execute(&mut **tx)
            .await
            .expect("delete policies")
            .rows_affected(),
        "scan_jobs" => sqlx::query("DELETE FROM scan_jobs WHERE id = $1")
            .bind(ids.scan_job_a)
            .execute(&mut **tx)
            .await
            .expect("delete scan_jobs")
            .rows_affected(),
        "scan_results" => sqlx::query("DELETE FROM scan_results WHERE id = $1")
            .bind(ids.scan_result_a2)
            .execute(&mut **tx)
            .await
            .expect("delete scan_results")
            .rows_affected(),
        "compliance_findings" => sqlx::query("DELETE FROM compliance_findings WHERE id = $1")
            .bind(ids.compliance_a)
            .execute(&mut **tx)
            .await
            .expect("delete compliance_findings")
            .rows_affected(),
        "vulnerability_findings" => sqlx::query("DELETE FROM vulnerability_findings WHERE id = $1")
            .bind(ids.vuln_a)
            .execute(&mut **tx)
            .await
            .expect("delete vulnerability_findings")
            .rows_affected(),
        "remediation_requests" => sqlx::query("DELETE FROM remediation_requests WHERE id = $1")
            .bind(ids.remediation_req_a)
            .execute(&mut **tx)
            .await
            .expect("delete remediation_requests")
            .rows_affected(),
        "remediation_executions" => sqlx::query("DELETE FROM remediation_executions WHERE id = $1")
            .bind(ids.remediation_exec_a)
            .execute(&mut **tx)
            .await
            .expect("delete remediation_executions")
            .rows_affected(),
        other => panic!("unexpected mutable table {other}"),
    };

    (updated, deleted)
}

#[tokio::test]
async fn rls_isolation_across_all_tenant_tables() {
    let (_container, migrator, app, _app_url) = start_timescaledb().await;

    // 1. Verify role privileges:
    //    - aegis_migrator: NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS
    //    - aegis_app:      NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS
    let (mig_super, mig_createdb, mig_createrole, mig_bypassrls): (bool, bool, bool, bool) =
        sqlx::query_as(
            "SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls
             FROM pg_roles WHERE rolname = 'aegis_migrator'",
        )
        .fetch_one(&migrator)
        .await
        .expect("query aegis_migrator role flags");
    assert!(!mig_super, "aegis_migrator must not be SUPERUSER");
    assert!(!mig_createdb, "aegis_migrator must not have CREATEDB");
    assert!(!mig_createrole, "aegis_migrator must not have CREATEROLE");
    assert!(
        mig_bypassrls,
        "aegis_migrator must have BYPASSRLS for SECURITY DEFINER pre-tenant lookups"
    );

    let (rolsuper, rolcreatedb, rolcreaterole, rolbypassrls): (bool, bool, bool, bool) =
        sqlx::query_as(
            "SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls
             FROM pg_roles WHERE rolname = 'aegis_app'",
        )
        .fetch_one(&migrator)
        .await
        .expect("query aegis_app role flags");
    assert!(!rolsuper, "aegis_app must not be SUPERUSER");
    assert!(!rolcreatedb, "aegis_app must not have CREATEDB");
    assert!(!rolcreaterole, "aegis_app must not have CREATEROLE");
    assert!(!rolbypassrls, "aegis_app must have NOBYPASSRLS");

    for table in TENANT_TABLES {
        let (rls_enabled, rls_forced): (bool, bool) = sqlx::query_as(
            "SELECT relrowsecurity, relforcerowsecurity
             FROM pg_class WHERE relname = $1 AND relnamespace = 'public'::regnamespace",
        )
        .bind(table)
        .fetch_one(&migrator)
        .await
        .unwrap_or_else(|e| panic!("query pg_class for {table}: {e}"));
        assert!(rls_enabled, "{table} must have ENABLE ROW LEVEL SECURITY");
        assert!(rls_forced, "{table} must have FORCE ROW LEVEL SECURITY");
    }

    // 2. Seed global organizations and users as migrator.
    let ids = SeedIds {
        org_a: Uuid::new_v4(),
        org_b: Uuid::new_v4(),
        user_a: Uuid::new_v4(),
        user_b: Uuid::new_v4(),
        membership_a: Uuid::new_v4(),
        host_group_a: Uuid::new_v4(),
        token_a: Uuid::new_v4(),
        agent_a: Uuid::new_v4(),
        cert_a: Uuid::new_v4(),
        policy_a: Uuid::new_v4(),
        scan_job_a: Uuid::new_v4(),
        scan_result_a1: Uuid::new_v4(),
        scan_result_a2: Uuid::new_v4(),
        compliance_a: Uuid::new_v4(),
        vuln_a: Uuid::new_v4(),
        remediation_req_a: Uuid::new_v4(),
        remediation_exec_a: Uuid::new_v4(),
        audit_a: Uuid::new_v4(),
    };

    sqlx::query("INSERT INTO organizations (id, slug, name) VALUES ($1, 'org-a', 'Org A'), ($2, 'org-b', 'Org B')")
        .bind(ids.org_a)
        .bind(ids.org_b)
        .execute(&migrator)
        .await
        .expect("seed organizations");

    sqlx::query(
        "INSERT INTO users (id, email, display_name, auth_provider)
         VALUES ($1, 'alice@orga.test', 'Alice', 'local'),
                ($2, 'bob@orgb.test', 'Bob', 'local')",
    )
    .bind(ids.user_a)
    .bind(ids.user_b)
    .execute(&migrator)
    .await
    .expect("seed users");

    let ctx_a = TenantContext::for_user(ids.org_a, ids.user_a, OrgRole::Owner, vec![]);
    let ctx_b = TenantContext::for_user(ids.org_b, ids.user_b, OrgRole::Owner, vec![]);

    // 3. Org A inserts and reads its own rows across all 13 tenant tables.
    with_tenant_tx(&app, &ctx_a, |tx| {
        Box::pin(async move {
            insert_org_a_rows(tx, &ids).await?;
            for table in TENANT_TABLES {
                let count = count_table_in_tx(tx, table).await;
                let expected = if table == "scan_results" { 2 } else { 1 };
                assert_eq!(
                    count, expected,
                    "Org A expected {expected} row(s) in {table}"
                );
            }
            Ok::<(), DatabaseError>(())
        })
    })
    .await
    .expect("Org A seed and read");

    // 4. Org B sees 0 rows on SELECT, affects 0 rows on UPDATE/DELETE across mutable tables,
    //    and fails with SQLSTATE 42501 on forged INSERT for every tenant table.
    with_tenant_tx(&app, &ctx_b, |tx| {
        Box::pin(async move {
            for table in TENANT_TABLES {
                let count = count_table_in_tx(tx, table).await;
                assert_eq!(count, 0, "Org B must see 0 rows in {table}");
            }
            for table in TENANT_TABLES.iter().copied().filter(|t| *t != "audit_logs") {
                let (updated, deleted) =
                    attempt_cross_tenant_update_and_delete(tx, table, &ids).await;
                assert_eq!(
                    updated, 0,
                    "Org B UPDATE must affect 0 Org A rows in {table}"
                );
                assert_eq!(
                    deleted, 0,
                    "Org B DELETE must affect 0 Org A rows in {table}"
                );
            }
            Ok::<(), DatabaseError>(())
        })
    })
    .await
    .expect("Org B read/update/delete isolation");

    for table in TENANT_TABLES {
        let res = with_tenant_tx(&app, &ctx_b, |tx| {
            Box::pin(async move { attempt_forged_insert(tx, table, &ids).await })
        })
        .await;
        let err = res.expect_err(&format!("forged INSERT by Org B into {table} must fail"));
        assert_pg_sqlstate(err, "42501", &format!("forged INSERT into {table}"));
    }

    // 5. Verify Org A data remains untouched after Org B's cross-tenant attempts.
    with_tenant_tx(&app, &ctx_a, |tx| {
        Box::pin(async move {
            for table in TENANT_TABLES {
                let count = count_table_in_tx(tx, table).await;
                let expected = if table == "scan_results" { 2 } else { 1 };
                assert_eq!(
                    count, expected,
                    "Org A row(s) in {table} must remain intact"
                );
            }
            Ok::<(), DatabaseError>(())
        })
    })
    .await
    .expect("Org A intact check");

    // 6. Pooled connection reuse: transaction-local set_config must clear on COMMIT and ROLLBACK.
    with_tenant_tx(&app, &ctx_a, |tx| {
        Box::pin(async move {
            let count = count_table_in_tx(tx, "agents").await;
            assert_eq!(count, 1);
            Ok::<(), DatabaseError>(())
        })
    })
    .await
    .expect("Org A commit before pool reuse check");

    for table in TENANT_TABLES {
        let count = count_table_on_pool(&app, table).await;
        assert_eq!(
            count, 0,
            "plain pool query after committed Org A tx must see 0 rows in {table}"
        );
    }

    let rollback_err = with_tenant_tx(&app, &ctx_a, |tx| {
        Box::pin(async move {
            let count = count_table_in_tx(tx, "agents").await;
            assert_eq!(count, 1);
            Err::<(), DatabaseError>(DatabaseError::Forbidden("simulated abort".to_string()))
        })
    })
    .await;
    assert!(rollback_err.is_err());

    for table in TENANT_TABLES {
        let count = count_table_on_pool(&app, table).await;
        assert_eq!(
            count, 0,
            "plain pool query after rolled-back Org A tx must see 0 rows in {table}"
        );
    }

    // 7. audit_logs immutability: aegis_app cannot UPDATE, DELETE, or TRUNCATE even for Org A.
    let update_audit_err = with_tenant_tx(&app, &ctx_a, |tx| {
        Box::pin(async move {
            sqlx::query("UPDATE audit_logs SET outcome = 'denied' WHERE id = $1")
                .bind(ids.audit_a)
                .execute(&mut **tx)
                .await?;
            Ok::<(), DatabaseError>(())
        })
    })
    .await
    .expect_err("aegis_app UPDATE on audit_logs must fail");
    assert_pg_sqlstate(update_audit_err, "42501", "UPDATE audit_logs as aegis_app");

    let delete_audit_err = with_tenant_tx(&app, &ctx_a, |tx| {
        Box::pin(async move {
            sqlx::query("DELETE FROM audit_logs WHERE id = $1")
                .bind(ids.audit_a)
                .execute(&mut **tx)
                .await?;
            Ok::<(), DatabaseError>(())
        })
    })
    .await
    .expect_err("aegis_app DELETE on audit_logs must fail");
    assert_pg_sqlstate(delete_audit_err, "42501", "DELETE audit_logs as aegis_app");

    let truncate_audit_err = with_tenant_tx(&app, &ctx_a, |tx| {
        Box::pin(async move {
            sqlx::query("TRUNCATE audit_logs")
                .execute(&mut **tx)
                .await?;
            Ok::<(), DatabaseError>(())
        })
    })
    .await
    .expect_err("aegis_app TRUNCATE on audit_logs must fail");
    assert_pg_sqlstate(
        truncate_audit_err,
        "42501",
        "TRUNCATE audit_logs as aegis_app",
    );

    with_tenant_tx(&app, &ctx_a, |tx| {
        Box::pin(async move {
            let count = count_table_in_tx(tx, "audit_logs").await;
            assert_eq!(count, 1, "audit_logs row must remain intact");
            Ok::<(), DatabaseError>(())
        })
    })
    .await
    .expect("audit_logs row still present");
}

#[tokio::test]
async fn pre_tenant_security_definer_lookups_and_token_race() {
    let (_container, migrator, _single_app, app_url) = start_timescaledb().await;
    let app = wait_for_pool(&app_url, 16, false).await;

    let org_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();
    let host_group_id = Uuid::new_v4();
    let refresh_id = Uuid::new_v4();
    let family_id = Uuid::new_v4();
    let now = Utc::now();

    let oidc_cfg = serde_json::json!({
        "issuer": "https://idp.example.test/default",
        "client_id": "aegis-web",
        "role_map": { "aegis-owners": "owner" }
    });

    sqlx::query(
        "INSERT INTO organizations (id, slug, name, oidc_config)
         VALUES ($1, 'org-pretenant', 'Org Pretenant', $2)",
    )
    .bind(org_id)
    .bind(&oidc_cfg)
    .execute(&migrator)
    .await
    .expect("seed org");

    // Verify users_email_lowercase_chk rejects uppercase email inserts.
    let upper_email_err: DatabaseError = sqlx::query(
        "INSERT INTO users (id, email, display_name, auth_provider)
         VALUES ($1, 'UPPER@ORGA.TEST', 'Upper User', 'local')",
    )
    .bind(Uuid::new_v4())
    .execute(&migrator)
    .await
    .expect_err("uppercase email must violate users_email_lowercase_chk")
    .into();
    assert_pg_sqlstate(upper_email_err, "23514", "users_email_lowercase_chk");

    sqlx::query(
        "INSERT INTO users (id, email, display_name, password_hash, auth_provider, is_active)
         VALUES ($1, 'alice@orga.test', 'Alice', '$argon2id$v=19$m=19456,t=2,p=1$stub', 'local', true)",
    )
    .bind(user_id)
    .execute(&migrator)
    .await
    .expect("seed lowercase user");

    let refresh_hash = vec![42_u8; 32];
    sqlx::query(
        "INSERT INTO refresh_tokens (id, user_id, org_id, token_hash, family_id, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(refresh_id)
    .bind(user_id)
    .bind(org_id)
    .bind(&refresh_hash)
    .bind(family_id)
    .bind(now + ChronoDuration::days(7))
    .execute(&migrator)
    .await
    .expect("seed refresh token");

    let ctx = TenantContext::for_user(org_id, user_id, OrgRole::Owner, vec![]);
    let single_use_token_id = Uuid::new_v4();
    let single_use_hash = vec![77_u8; 32];
    let expired_hash = vec![78_u8; 32];
    let revoked_hash = vec![79_u8; 32];

    let single_use_hash_for_seed = single_use_hash.clone();
    let expired_hash_for_seed = expired_hash.clone();
    let revoked_hash_for_seed = revoked_hash.clone();
    with_tenant_tx(&app, &ctx, |tx| {
        Box::pin(async move {
            sqlx::query("INSERT INTO host_groups (id, org_id, name) VALUES ($1, $2, 'edge-prod')")
                .bind(host_group_id)
                .bind(org_id)
                .execute(&mut **tx)
                .await?;

            sqlx::query(
                "INSERT INTO org_memberships (org_id, user_id, role, allowed_host_group_ids)
                 VALUES ($1, $2, 'owner', $3)",
            )
            .bind(org_id)
            .bind(user_id)
            .bind(vec![host_group_id])
            .execute(&mut **tx)
            .await?;

            // Valid single-use token
            sqlx::query(
                "INSERT INTO enrollment_tokens (id, org_id, host_group_id, label, token_hash, max_uses, expires_at, created_by)
                 VALUES ($1, $2, $3, 'single-use', $4, 1, $5, $6)",
            )
            .bind(single_use_token_id)
            .bind(org_id)
            .bind(host_group_id)
            .bind(single_use_hash_for_seed)
            .bind(now + ChronoDuration::hours(1))
            .bind(user_id)
            .execute(&mut **tx)
            .await?;

            // Expired token
            sqlx::query(
                "INSERT INTO enrollment_tokens (org_id, host_group_id, label, token_hash, max_uses, expires_at, created_by)
                 VALUES ($1, $2, 'expired', $3, 5, $4, $5)",
            )
            .bind(org_id)
            .bind(host_group_id)
            .bind(expired_hash_for_seed)
            .bind(now - ChronoDuration::minutes(5))
            .bind(user_id)
            .execute(&mut **tx)
            .await?;

            // Revoked token
            sqlx::query(
                "INSERT INTO enrollment_tokens (org_id, host_group_id, label, token_hash, max_uses, expires_at, revoked_at, created_by)
                 VALUES ($1, $2, 'revoked', $3, 5, $4, $5, $6)",
            )
            .bind(org_id)
            .bind(host_group_id)
            .bind(revoked_hash_for_seed)
            .bind(now + ChronoDuration::hours(1))
            .bind(now - ChronoDuration::seconds(10))
            .bind(user_id)
            .execute(&mut **tx)
            .await?;

            Ok::<(), DatabaseError>(())
        })
    })
    .await
    .expect("seed host_group, membership, and enrollment tokens");

    // Sanity check: direct SELECT on org_memberships and enrollment_tokens with app.current_org_id
    // unset returns 0 rows because FORCE ROW LEVEL SECURITY is active for aegis_app.
    assert_eq!(count_table_on_pool(&app, "org_memberships").await, 0);
    assert_eq!(count_table_on_pool(&app, "enrollment_tokens").await, 0);

    // 1. aegis_lookup_user_for_login (case-insensitive email lookup with app.current_org_id unset)
    #[derive(sqlx::FromRow)]
    struct LoginRow {
        user_id: Uuid,
        email: String,
        display_name: String,
        password_hash: Option<String>,
        auth_provider: String,
        oidc_issuer: Option<String>,
        oidc_subject: Option<String>,
        is_active: bool,
    }

    let login_row: Option<LoginRow> = sqlx::query_as(
        "SELECT user_id, email, display_name, password_hash, auth_provider, oidc_issuer, oidc_subject, is_active
         FROM aegis_lookup_user_for_login($1)",
    )
    .bind("ALICE@ORGA.TEST")
    .fetch_optional(&app)
    .await
    .expect("call aegis_lookup_user_for_login");
    let login_row = login_row.expect("aegis_lookup_user_for_login must match case-insensitively");
    assert_eq!(login_row.user_id, user_id);
    assert_eq!(login_row.email, "alice@orga.test");
    assert_eq!(login_row.display_name, "Alice");
    assert!(login_row.password_hash.is_some());
    assert_eq!(login_row.auth_provider, "local");
    assert!(login_row.oidc_issuer.is_none());
    assert!(login_row.oidc_subject.is_none());
    assert!(login_row.is_active);

    // 2. aegis_lookup_user_memberships (bypasses FORCE RLS on org_memberships via row_security=off)
    let memberships: Vec<(Uuid, String, String, String, Vec<Uuid>)> = sqlx::query_as(
        "SELECT org_id, org_slug, org_name, role, allowed_host_group_ids
         FROM aegis_lookup_user_memberships($1)",
    )
    .bind(user_id)
    .fetch_all(&app)
    .await
    .expect("call aegis_lookup_user_memberships");
    assert_eq!(memberships.len(), 1);
    assert_eq!(memberships[0].0, org_id);
    assert_eq!(memberships[0].1, "org-pretenant");
    assert_eq!(memberships[0].2, "Org Pretenant");
    assert_eq!(memberships[0].3, "owner");
    assert_eq!(memberships[0].4, vec![host_group_id]);

    // 3. aegis_lookup_refresh_token
    #[derive(sqlx::FromRow)]
    struct RefreshTokenRow {
        id: Uuid,
        user_id: Uuid,
        org_id: Uuid,
        family_id: Uuid,
        expires_at: chrono::DateTime<Utc>,
        revoked_at: Option<chrono::DateTime<Utc>>,
    }

    let rt_row: Option<RefreshTokenRow> = sqlx::query_as(
        "SELECT id, user_id, org_id, family_id, expires_at, revoked_at
         FROM aegis_lookup_refresh_token($1)",
    )
    .bind(&refresh_hash)
    .fetch_optional(&app)
    .await
    .expect("call aegis_lookup_refresh_token");
    let rt_row = rt_row.expect("aegis_lookup_refresh_token must find seeded token");
    assert_eq!(rt_row.id, refresh_id);
    assert_eq!(rt_row.user_id, user_id);
    assert_eq!(rt_row.org_id, org_id);
    assert_eq!(rt_row.family_id, family_id);
    assert!(rt_row.expires_at > now);
    assert!(rt_row.revoked_at.is_none());

    // 4. aegis_lookup_org_oidc_config
    let oidc_row: Option<(Uuid, String, Option<serde_json::Value>)> = sqlx::query_as(
        "SELECT org_id, org_slug, oidc_config FROM aegis_lookup_org_oidc_config($1)",
    )
    .bind("org-pretenant")
    .fetch_optional(&app)
    .await
    .expect("call aegis_lookup_org_oidc_config");
    let (oidc_org_id, oidc_slug, oidc_val) =
        oidc_row.expect("aegis_lookup_org_oidc_config must find seeded org");
    assert_eq!(oidc_org_id, org_id);
    assert_eq!(oidc_slug, "org-pretenant");
    assert_eq!(oidc_val, Some(oidc_cfg));

    // 5. aegis_consume_enrollment_token: expired & revoked return 0 rows, and 8 concurrent callers
    //    racing for a max_uses = 1 token yield exactly 1 winner and 7 empty results.
    let expired_res: Option<(Uuid, Uuid, Option<Uuid>)> = sqlx::query_as(
        "SELECT token_id, org_id, host_group_id FROM aegis_consume_enrollment_token($1)",
    )
    .bind(&expired_hash)
    .fetch_optional(&app)
    .await
    .expect("consume expired token");
    assert!(expired_res.is_none(), "expired token must be rejected");

    let revoked_res: Option<(Uuid, Uuid, Option<Uuid>)> = sqlx::query_as(
        "SELECT token_id, org_id, host_group_id FROM aegis_consume_enrollment_token($1)",
    )
    .bind(&revoked_hash)
    .fetch_optional(&app)
    .await
    .expect("consume revoked token");
    assert!(revoked_res.is_none(), "revoked token must be rejected");

    let callers = 8;
    let barrier = Arc::new(Barrier::new(callers));
    let mut set = JoinSet::new();
    for _ in 0..callers {
        let pool = app.clone();
        let hash = single_use_hash.clone();
        let gate = Arc::clone(&barrier);
        set.spawn(async move {
            gate.wait().await;
            sqlx::query_as::<_, (Uuid, Uuid, Option<Uuid>)>(
                "SELECT token_id, org_id, host_group_id FROM aegis_consume_enrollment_token($1)",
            )
            .bind(hash)
            .fetch_optional(&pool)
            .await
            .expect("concurrent aegis_consume_enrollment_token query")
        });
    }

    let mut winners = Vec::new();
    let mut losers = 0usize;
    while let Some(joined) = set.join_next().await {
        match joined.expect("task panicked") {
            Some(row) => winners.push(row),
            None => losers += 1,
        }
    }

    assert_eq!(winners.len(), 1, "exactly 1 concurrent caller must win");
    assert_eq!(losers, callers - 1, "all other 7 callers must get 0 rows");
    assert_eq!(
        winners[0],
        (single_use_token_id, org_id, Some(host_group_id))
    );

    let used_count: i32 = with_tenant_tx(&app, &ctx, |tx| {
        Box::pin(async move {
            let count = sqlx::query_scalar::<_, i32>(
                "SELECT used_count FROM enrollment_tokens WHERE id = $1",
            )
            .bind(single_use_token_id)
            .fetch_one(&mut **tx)
            .await?;
            Ok::<i32, DatabaseError>(count)
        })
    })
    .await
    .expect("verify enrollment_tokens.used_count");
    assert_eq!(used_count, 1);
}

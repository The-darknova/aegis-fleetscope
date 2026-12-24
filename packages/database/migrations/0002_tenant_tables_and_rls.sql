-- 0002_tenant_tables_and_rls.sql
-- Creates all 13 tenant-scoped tables with ENABLE + FORCE ROW LEVEL SECURITY
-- and configures the TimescaleDB scan_results hypertable, compression, and retention.

-- 1. org_memberships
CREATE TABLE org_memberships (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'operator', 'auditor')),
    allowed_host_group_ids UUID[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX idx_org_memberships_org_user ON org_memberships (org_id, user_id);

ALTER TABLE org_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE org_memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_org_memberships ON org_memberships
    USING (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

-- 2. host_groups
CREATE TABLE host_groups (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    tags JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX idx_host_groups_org_name ON host_groups (org_id, name);

ALTER TABLE host_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE host_groups FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_host_groups ON host_groups
    USING (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

-- 3. enrollment_tokens
CREATE TABLE enrollment_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    host_group_id UUID REFERENCES host_groups(id) ON DELETE SET NULL,
    label TEXT NOT NULL,
    token_hash BYTEA NOT NULL UNIQUE,
    max_uses INTEGER NOT NULL DEFAULT 1 CHECK (max_uses > 0),
    used_count INTEGER NOT NULL DEFAULT 0 CHECK (used_count >= 0 AND used_count <= max_uses),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_by UUID NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_enrollment_tokens_org_expires ON enrollment_tokens (org_id, expires_at DESC);

ALTER TABLE enrollment_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE enrollment_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_enrollment_tokens ON enrollment_tokens
    USING (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

-- 4. agents
CREATE TABLE agents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    host_group_id UUID REFERENCES host_groups(id) ON DELETE SET NULL,
    hostname TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('linux_host', 'container_host', 'k8s_node')),
    os_name TEXT NOT NULL DEFAULT '',
    os_version TEXT NOT NULL DEFAULT '',
    kernel_version TEXT NOT NULL DEFAULT '',
    arch TEXT NOT NULL DEFAULT '',
    agent_version TEXT NOT NULL DEFAULT '',
    capabilities TEXT[] NOT NULL DEFAULT '{}',
    status TEXT NOT NULL CHECK (status IN ('online', 'offline', 'degraded', 'revoked')),
    last_seen_at TIMESTAMPTZ,
    compliance_score REAL,
    vuln_critical_count INTEGER NOT NULL DEFAULT 0,
    vuln_high_count INTEGER NOT NULL DEFAULT 0,
    inventory JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_agents_org_status ON agents (org_id, status);
CREATE INDEX idx_agents_org_host_group ON agents (org_id, host_group_id);
CREATE INDEX idx_agents_org_hostname ON agents (org_id, hostname);

ALTER TABLE agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE agents FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_agents ON agents
    USING (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

-- 5. agent_certificates
CREATE TABLE agent_certificates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    agent_id UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    serial_hex TEXT NOT NULL UNIQUE,
    fingerprint_sha256 BYTEA NOT NULL UNIQUE,
    issuer_kind TEXT NOT NULL CHECK (issuer_kind IN ('internal_ca', 'external_pki')),
    not_before TIMESTAMPTZ NOT NULL,
    not_after TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revocation_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_agent_certificates_org_agent ON agent_certificates (org_id, agent_id);

ALTER TABLE agent_certificates ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_certificates FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_agent_certificates ON agent_certificates
    USING (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

-- 6. policies
CREATE TABLE policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    engine TEXT NOT NULL CHECK (engine IN ('openscap', 'trivy')),
    target_type TEXT NOT NULL CHECK (target_type IN ('host', 'filesystem', 'image', 'kubernetes')),
    profile_id TEXT NOT NULL,
    content_ref TEXT NOT NULL,
    content_sha256 TEXT,
    schedule_cron TEXT,
    host_group_ids UUID[] NOT NULL DEFAULT '{}',
    is_enabled BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_policies_org_engine ON policies (org_id, engine);

ALTER TABLE policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE policies FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_policies ON policies
    USING (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

-- 7. scan_jobs
CREATE TABLE scan_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    agent_id UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    policy_id UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    engine TEXT NOT NULL CHECK (engine IN ('openscap', 'trivy')),
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'ingesting', 'completed', 'failed', 'cancelled')),
    triggered_by UUID REFERENCES users(id) ON DELETE SET NULL,
    error_message TEXT,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_scan_jobs_org_status_created ON scan_jobs (org_id, status, created_at DESC);
CREATE INDEX idx_scan_jobs_org_agent_created ON scan_jobs (org_id, agent_id, created_at DESC);

ALTER TABLE scan_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_scan_jobs ON scan_jobs
    USING (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

-- 8. scan_results (TimescaleDB hypertable)
CREATE TABLE scan_results (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    scanned_at TIMESTAMPTZ NOT NULL,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    agent_id UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    scan_job_id UUID NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
    policy_id UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    engine TEXT NOT NULL CHECK (engine IN ('openscap', 'trivy')),
    score REAL,
    previous_score REAL,
    score_delta REAL,
    passed_count INTEGER NOT NULL DEFAULT 0,
    failed_count INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    drift_new_failures INTEGER NOT NULL DEFAULT 0,
    drift_resolved INTEGER NOT NULL DEFAULT 0,
    payload_sha256 TEXT NOT NULL,
    summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (id, scanned_at)
);

CREATE INDEX idx_scan_results_org_agent_time ON scan_results (org_id, agent_id, scanned_at DESC);
CREATE INDEX idx_scan_results_org_policy_time ON scan_results (org_id, policy_id, engine, scanned_at DESC);

SELECT create_hypertable('scan_results', by_range('scanned_at', INTERVAL '7 days'));

-- TimescaleDB 2.17 forbids native chunk compression on tables with Row-Level Security
-- ("compression cannot be used on table with row security"). Forced RLS takes
-- precedence as a non-negotiable tenant isolation invariant; retention policy
-- remains active for chunk lifecycle management.
SELECT add_retention_policy('scan_results', INTERVAL '365 days');

ALTER TABLE scan_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_results FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_scan_results ON scan_results
    USING (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

-- 9. compliance_findings
CREATE TABLE compliance_findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    scan_result_id UUID NOT NULL,
    scanned_at TIMESTAMPTZ NOT NULL,
    agent_id UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    policy_id UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unknown')),
    result TEXT NOT NULL CHECK (result IN ('pass', 'fail', 'error', 'notapplicable', 'notchecked', 'fixed')),
    drift_state TEXT NOT NULL CHECK (drift_state IN ('unchanged', 'regressed', 'resolved', 'new')),
    remediation_available BOOLEAN NOT NULL DEFAULT false,
    fixer_id TEXT
);

CREATE INDEX idx_compliance_findings_org_agent_time ON compliance_findings (org_id, agent_id, scanned_at DESC);
CREATE INDEX idx_compliance_findings_org_rule_result ON compliance_findings (org_id, rule_id, result);
CREATE INDEX idx_compliance_findings_org_scan_result ON compliance_findings (org_id, scan_result_id);

ALTER TABLE compliance_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance_findings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_compliance_findings ON compliance_findings
    USING (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

-- 10. vulnerability_findings
CREATE TABLE vulnerability_findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    scan_result_id UUID NOT NULL,
    scanned_at TIMESTAMPTZ NOT NULL,
    agent_id UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    vuln_id TEXT NOT NULL,
    finding_kind TEXT NOT NULL CHECK (finding_kind IN ('vulnerability', 'misconfig', 'secret')),
    target TEXT NOT NULL,
    package_name TEXT NOT NULL DEFAULT '',
    installed_version TEXT NOT NULL DEFAULT '',
    fixed_version TEXT,
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unknown')),
    title TEXT NOT NULL DEFAULT '',
    drift_state TEXT NOT NULL CHECK (drift_state IN ('unchanged', 'new', 'resolved'))
);

CREATE INDEX idx_vulnerability_findings_org_agent_sev ON vulnerability_findings (org_id, agent_id, severity);
CREATE INDEX idx_vulnerability_findings_org_vuln ON vulnerability_findings (org_id, vuln_id);
CREATE INDEX idx_vulnerability_findings_org_scan_result ON vulnerability_findings (org_id, scan_result_id);

ALTER TABLE vulnerability_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE vulnerability_findings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_vulnerability_findings ON vulnerability_findings
    USING (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

-- 11. remediation_requests
CREATE TABLE remediation_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    agent_id UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('oscap_rule', 'builtin_fixer')),
    target_ref TEXT NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT true,
    status TEXT NOT NULL CHECK (status IN ('pending_approval', 'approved', 'rejected', 'dispatched', 'succeeded', 'failed', 'expired')),
    requested_by UUID NOT NULL REFERENCES users(id),
    approved_by UUID REFERENCES users(id),
    approved_at TIMESTAMPTZ,
    rejection_reason TEXT,
    payload_digest BYTEA NOT NULL,
    signature BYTEA,
    signing_key_id TEXT,
    nonce UUID NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_remediation_requests_org_status ON remediation_requests (org_id, status, created_at DESC);

ALTER TABLE remediation_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE remediation_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_remediation_requests ON remediation_requests
    USING (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

-- 12. remediation_executions
CREATE TABLE remediation_executions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    remediation_request_id UUID NOT NULL REFERENCES remediation_requests(id) ON DELETE CASCADE,
    agent_id UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    dry_run BOOLEAN NOT NULL,
    exit_code INTEGER NOT NULL,
    changed BOOLEAN NOT NULL,
    output_summary TEXT NOT NULL DEFAULT '',
    output_sha256 TEXT NOT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_remediation_executions_org_req ON remediation_executions (org_id, remediation_request_id);

ALTER TABLE remediation_executions ENABLE ROW LEVEL SECURITY;
ALTER TABLE remediation_executions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_remediation_executions ON remediation_executions
    USING (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

-- 13. audit_logs (append-only for aegis_app)
CREATE TABLE audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'agent', 'system')),
    actor_id UUID,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'failure')),
    ip_address INET,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX idx_audit_logs_org_occurred ON audit_logs (org_id, occurred_at DESC);
CREATE INDEX idx_audit_logs_org_action_occurred ON audit_logs (org_id, action, occurred_at DESC);

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_audit_logs ON audit_logs
    USING (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid)
    WITH CHECK (org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid);

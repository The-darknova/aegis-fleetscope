-- 0003_grants_and_security_definer_functions.sql
-- Least-privilege runtime permissions for aegis_app and tightly scoped
-- SECURITY DEFINER pre-tenant lookups owned by aegis_migrator.

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;

GRANT SELECT, INSERT, UPDATE, DELETE ON
    organizations,
    users,
    refresh_tokens,
    org_memberships,
    host_groups,
    enrollment_tokens,
    agents,
    agent_certificates,
    policies,
    scan_jobs,
    scan_results,
    compliance_findings,
    vulnerability_findings,
    remediation_requests,
    remediation_executions
TO aegis_app;

-- audit_logs is strictly append-only for the runtime application role.
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM aegis_app;
GRANT SELECT, INSERT ON audit_logs TO aegis_app;

GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO aegis_app;

-- 1. Atomically validate and consume an enrollment token before org_id is known.
CREATE OR REPLACE FUNCTION aegis_consume_enrollment_token(p_token_hash BYTEA)
RETURNS TABLE (
    token_id UUID,
    org_id UUID,
    host_group_id UUID
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    RETURN QUERY
    UPDATE public.enrollment_tokens AS et
    SET used_count = et.used_count + 1
    WHERE et.token_hash = p_token_hash
      AND et.revoked_at IS NULL
      AND et.expires_at > now()
      AND et.used_count < et.max_uses
    RETURNING et.id, et.org_id, et.host_group_id;
END;
$$;

REVOKE ALL ON FUNCTION aegis_consume_enrollment_token(BYTEA) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION aegis_consume_enrollment_token(BYTEA) TO aegis_app;

-- 2. Resolve user org memberships before a TenantContext has been selected.
CREATE OR REPLACE FUNCTION aegis_lookup_user_memberships(p_user_id UUID)
RETURNS TABLE (
    org_id UUID,
    org_slug TEXT,
    org_name TEXT,
    role TEXT,
    allowed_host_group_ids UUID[]
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    SELECT
        m.org_id,
        o.slug AS org_slug,
        o.name AS org_name,
        m.role,
        m.allowed_host_group_ids
    FROM public.org_memberships AS m
    INNER JOIN public.organizations AS o ON o.id = m.org_id
    WHERE m.user_id = p_user_id
    ORDER BY o.slug ASC;
$$;

REVOKE ALL ON FUNCTION aegis_lookup_user_memberships(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION aegis_lookup_user_memberships(UUID) TO aegis_app;

-- 3. Narrowly scoped user credential lookup by canonical email for login.
CREATE OR REPLACE FUNCTION aegis_lookup_user_for_login(p_email TEXT)
RETURNS TABLE (
    user_id UUID,
    email TEXT,
    display_name TEXT,
    password_hash TEXT,
    auth_provider TEXT,
    oidc_issuer TEXT,
    oidc_subject TEXT,
    is_active BOOLEAN
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    SELECT
        u.id AS user_id,
        u.email,
        u.display_name,
        u.password_hash,
        u.auth_provider,
        u.oidc_issuer,
        u.oidc_subject,
        u.is_active
    FROM public.users AS u
    WHERE u.email = lower(p_email)
    LIMIT 1;
$$;

REVOKE ALL ON FUNCTION aegis_lookup_user_for_login(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION aegis_lookup_user_for_login(TEXT) TO aegis_app;

-- 4. Narrowly scoped refresh token lookup by SHA-256 token hash.
CREATE OR REPLACE FUNCTION aegis_lookup_refresh_token(p_token_hash BYTEA)
RETURNS TABLE (
    id UUID,
    user_id UUID,
    org_id UUID,
    family_id UUID,
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    SELECT
        rt.id,
        rt.user_id,
        rt.org_id,
        rt.family_id,
        rt.expires_at,
        rt.revoked_at
    FROM public.refresh_tokens AS rt
    WHERE rt.token_hash = p_token_hash
    LIMIT 1;
$$;

REVOKE ALL ON FUNCTION aegis_lookup_refresh_token(BYTEA) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION aegis_lookup_refresh_token(BYTEA) TO aegis_app;

-- 5. Narrowly scoped organization OIDC configuration lookup by org slug.
CREATE OR REPLACE FUNCTION aegis_lookup_org_oidc_config(p_org_slug TEXT)
RETURNS TABLE (
    org_id UUID,
    org_slug TEXT,
    oidc_config JSONB
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    SELECT
        o.id AS org_id,
        o.slug AS org_slug,
        o.oidc_config
    FROM public.organizations AS o
    WHERE o.slug = p_org_slug
    LIMIT 1;
$$;

REVOKE ALL ON FUNCTION aegis_lookup_org_oidc_config(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION aegis_lookup_org_oidc_config(TEXT) TO aegis_app;

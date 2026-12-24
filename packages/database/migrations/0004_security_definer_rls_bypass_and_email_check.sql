-- 0004_security_definer_rls_bypass_and_email_check.sql
-- Sets row_security = off on pre-tenant SECURITY DEFINER functions that query
-- FORCE RLS tables (owned by aegis_migrator with BYPASSRLS) and enforces
-- lowercase canonical emails at the database constraint layer.

ALTER FUNCTION aegis_consume_enrollment_token(BYTEA) SET row_security = off;
ALTER FUNCTION aegis_lookup_user_memberships(UUID) SET row_security = off;

ALTER TABLE users
    ADD CONSTRAINT users_email_lowercase_chk CHECK (email = lower(email));

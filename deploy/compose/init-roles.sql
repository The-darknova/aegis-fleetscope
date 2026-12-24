-- Initialize Aegis FleetScope PostgreSQL roles for local dev and Compose.
-- aegis_migrator: schema owner that applies migrations and TimescaleDB policies.
-- aegis_app: runtime application role with NOBYPASSRLS (enforces forced RLS).

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_migrator') THEN
        CREATE ROLE aegis_migrator WITH LOGIN PASSWORD 'aegis_migrator_dev' NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS;
    ELSE
        ALTER ROLE aegis_migrator WITH BYPASSRLS;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_app') THEN
        CREATE ROLE aegis_app WITH LOGIN PASSWORD 'aegis_app_dev' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

-- Enable required extensions as superuser during DB initialization so aegis_migrator
-- does not require SUPERUSER privileges during migrations.
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS timescaledb;

ALTER DATABASE aegis_fleetscope OWNER TO aegis_migrator;
ALTER SCHEMA public OWNER TO aegis_migrator;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT ALL ON SCHEMA public TO aegis_migrator;
GRANT USAGE ON SCHEMA public TO aegis_app;

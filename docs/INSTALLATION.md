# Aegis FleetScope v3.0 - Installation Guide

This guide covers installing and configuring Aegis FleetScope v3.0 across local development, Docker Compose, production Kubernetes (Helm), and Linux endpoint hosts running `aegis-agent`.

For day-2 administration, rotation, backup/restore, and troubleshooting, see [docs/MANAGEMENT.md](./MANAGEMENT.md).

---

## 1. Prerequisites & Supported Platforms

### Control Plane Build & Tooling

| Component | Requirement | Notes |
| :--- | :--- | :--- |
| Rust toolchain | `stable` (`rustfmt`, `clippy`) | Defined in [rust-toolchain.toml](../rust-toolchain.toml) |
| Protobuf compiler | `protoc` | Required to compile `packages/shared-proto` |
| Node.js | 22.x (LTS) | Used by `apps/dashboard` and `packages/api-client` |
| Package manager | `pnpm` 10.x | Use `pnpm` only (never `npm` or `yarn`) |
| Docker & Compose | Docker Engine 24+ / Compose v2 | Required for local stack, Compose deployment, and integration tests |
| OpenSSL | 3.x | Generates ECDSA P-256 TLS/mTLS certs and Ed25519 signing keys |
| Make | GNU Make | Drives workspace commands (`make help`) |

### Production Deployment & Endpoint Scanners

| Component | Requirement | Notes |
| :--- | :--- | :--- |
| Database | PostgreSQL 16 + TimescaleDB 2.17+ | Requires `pgcrypto` and `timescaledb` extensions |
| Messaging | NATS Server 2.10+ with JetStream | Started with `-js` and persistent store directory |
| Edge Proxy | Nginx 1.27+ (or Ingress-Nginx) | TLS 1.3 termination, rate limiting, unbuffered SSE proxy |
| Kubernetes | Kubernetes 1.28+ and Helm 3 | For `deploy/helm/aegis-fleetscope` |
| Linux Agent | Linux (x86_64 or aarch64) with `systemd` | Runs `aegis-agent` as an endpoint daemon |
| OpenSCAP | `oscap` + SCAP Security Guide XML | e.g., `/usr/share/xml/scap/ssg/content/ssg-ubuntu2404-ds.xml` |
| Trivy | `trivy` binary | Container image and filesystem vulnerability scanning |

---

## 2. Local Development Quick Start

### Step 1: Clone and Configure Environment

```bash
git clone https://github.com/The-darknova/aegis-fleetscope.git
cd aegis-fleetscope
cp .env.example .env
```

Review [.env.example](../.env.example). In `AEGIS_ENV=dev`, `aegis-backend` falls back to local defaults for development paths and URLs.

### Step 2: Generate Dev Certificates and Start Infrastructure

`make dev-up` runs `make certs-dev` (generating the dev Root CA, server TLS cert, test agent mTLS cert, and Ed25519 JWT/remediation keypairs under gitignored `deploy/certs/dev/`), starts PostgreSQL/TimescaleDB and NATS JetStream, waits for healthchecks, and applies SQLx migrations under `aegis_migrator`.

```bash
make dev-up
```

To regenerate certificates and keys from scratch:

```bash
./deploy/scripts/gen-dev-certs.sh --force
```

### Step 3: Seed Development Data

Seed the default local organization, owner user, host group, and enrollment token (`seed` is only permitted when `AEGIS_ENV=dev`):

```bash
AEGIS_ENV=dev cargo run -p aegis-backend -- seed
```

Default seeded values (defined in `apps/backend/src/seed.rs`):

| Resource | Default Value | Override Env Var |
| :--- | :--- | :--- |
| Organization | `aegis-dev` (`00000000-0000-0000-0000-000000000001`) | - |
| Owner email | `owner@aegis.local` | - |
| Owner password | `AegisDev!2026` | `AEGIS_DEV_OWNER_PASSWORD` |
| Host group | `default` (`00000000-0000-0000-0000-000000000020`) | - |
| Enrollment token | `aegis-dev-enroll-token` (100 uses, 24h TTL) | `AEGIS_DEV_ENROLL_TOKEN` |

### Step 4: Run Control Plane, Dashboard, and Agent Locally

Run each process in its own terminal (with `.env` exported, or relying on dev defaults):

```bash
# Terminal 1: HTTP/SSE (127.0.0.1:8080) + gRPC mTLS (127.0.0.1:50051)
AEGIS_ENV=dev cargo run -p aegis-backend -- serve

# Terminal 2: NATS JetStream ingestion workers + stale agent reaper
AEGIS_ENV=dev cargo run -p aegis-backend -- worker

# Terminal 3: Next.js 16 dashboard (http://127.0.0.1:3000)
pnpm install --frozen-lockfile
AEGIS_BACKEND_URL=http://127.0.0.1:8080 pnpm --dir apps/dashboard dev

# Terminal 4 (optional): Local endpoint agent
AEGIS_AGENT_SERVER_ENDPOINT=https://127.0.0.1:50051 \
AEGIS_AGENT_CA_CERT_PATH=deploy/certs/dev/ca.crt \
AEGIS_AGENT_STATE_DIR=/tmp/aegis-agent-dev \
AEGIS_AGENT_ENROLLMENT_MODE=token \
AEGIS_AGENT_ENROLLMENT_TOKEN=aegis-dev-enroll-token \
cargo run -p aegis-agent
```

Stop local infrastructure containers when finished:

```bash
make dev-down
```

---

## 3. Docker Compose Deployment

[deploy/compose/docker-compose.yml](../deploy/compose/docker-compose.yml) defines composable profiles:

| Profile | Services Included | Default Ports (Bound to `127.0.0.1`) |
| :--- | :--- | :--- |
| *(default)* | `postgres` (`timescale/timescaledb:2.17.2-pg16`), `nats` (`nats:2.10-alpine`) | `5432`, `4222`, `8222` (NATS monitor) |
| `full` | `backend` (`serve`), `worker` (`worker`), `dashboard` (Next.js standalone) | `8080`, `50051`, `3000` |
| `edge` | `nginx` (`nginx:1.27-alpine`, TLS 1.3 edge proxy) | `8443` |
| `oidc` | `oidc-test` (`ghcr.io/navikt/mock-oauth2-server:2.1.10`) | `8089` |
| `e2e` | `oidc-test` | `8089` |

### Running the Full Containerized Stack with TLS 1.3 Edge

```bash
# 1. Generate certificates and signing keys
make certs-dev

# 2. Start Postgres, NATS, backend, worker, dashboard, and Nginx edge
docker compose -f deploy/compose/docker-compose.yml \
  --profile full --profile edge up -d --build --wait

# 3. Apply database migrations (and optional dev seed)
make migrate
AEGIS_ENV=dev cargo run -p aegis-backend -- seed
```

To include the local test OIDC provider:

```bash
docker compose -f deploy/compose/docker-compose.yml \
  --profile full --profile edge --profile oidc up -d --wait
```

Access points:
- Dashboard & REST API (TLS 1.3 edge): `https://127.0.0.1:8443`
- Direct gRPC mTLS listener: `127.0.0.1:50051`
- NATS monitoring endpoint: `http://127.0.0.1:8222/healthz`

To tear down all profiles:

```bash
make dev-down
```

### Nginx Edge Proxy Configuration

[deploy/nginx/nginx.conf](../deploy/nginx/nginx.conf) enforces:
- **TLS 1.3 only** (`ssl_protocols TLSv1.3;`, `ssl_session_tickets off;`) with HTTP/2.
- **Security headers**: `Strict-Transport-Security`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, and `Content-Security-Policy`.
- **Auth rate limiting**: `limit_req_zone` on `/api/v1/auth/` (`60r/m`, `burst=20 nodelay`, returning HTTP `429`).
- **Unbuffered SSE streaming**: `/api/v1/events/stream` sets `proxy_buffering off`, `proxy_cache off`, `proxy_read_timeout 3600s`, `chunked_transfer_encoding on`, and `X-Accel-Buffering: no`.
- **Upstreams**: Routes `/api/v1/*` to `host.docker.internal:8080` and `/` to `host.docker.internal:3000` (with `extra_hosts: host.docker.internal:host-gateway` in Compose). In custom Docker networks or Kubernetes, point these upstreams to your backend and dashboard service DNS names.

### Container Images

Build production images from the repository root:

```bash
docker build -f deploy/compose/Dockerfile.backend -t aegis-fleetscope/backend:3.0.0 .
docker build -f deploy/compose/Dockerfile.dashboard -t aegis-fleetscope/dashboard:3.0.0 .
```

Both images run as non-root user `aegis` on Alpine Linux. `Dockerfile.backend` compiles with `SQLX_OFFLINE=true` using the committed `.sqlx/` query cache.

---

## 4. Production Kubernetes Deployment (Helm)

The starter chart lives at [deploy/helm/aegis-fleetscope](../deploy/helm/aegis-fleetscope).

### Step 1: Prepare PostgreSQL 16 + TimescaleDB

Aegis enforces tenant isolation using PostgreSQL Row-Level Security (RLS). Create two distinct database roles matching [deploy/compose/init-roles.sql](../deploy/compose/init-roles.sql):

- `aegis_migrator`: schema owner (`NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS`) used only for migrations.
- `aegis_app`: runtime role (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`) used by `serve` and `worker`.

Run as database superuser during initial provisioning:

```sql
CREATE ROLE aegis_migrator WITH LOGIN PASSWORD '<STRONG_MIGRATOR_PASSWORD>'
    NOSUPERUSER NOCREATEDB NOCREATEROLE BYPASSRLS;
CREATE ROLE aegis_app WITH LOGIN PASSWORD '<STRONG_APP_PASSWORD>'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;

CREATE DATABASE aegis_fleetscope OWNER aegis_migrator;
\c aegis_fleetscope

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS timescaledb;

ALTER SCHEMA public OWNER TO aegis_migrator;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT ALL ON SCHEMA public TO aegis_migrator;
GRANT USAGE ON SCHEMA public TO aegis_app;
```

### Step 2: Prepare NATS JetStream

Ensure a NATS 2.10+ server or cluster is reachable from the cluster namespace with JetStream enabled (`-js`) and persistent storage. On startup, `aegis-backend serve` and `aegis-backend worker` automatically provision the required streams (`AEGIS_SCANS`, `AEGIS_REMEDIATIONS`, `AEGIS_CONTROL`, `AEGIS_EVENTS`).

### Step 3: Provision PKI Certificates and Signing Keys

Create a Kubernetes namespace and generate production keys outside git:

1. **TLS/mTLS Root CA** (`ca.crt` and, in `internal` PKI mode, `ca.key`).
2. **Backend gRPC Server TLS cert/key** (`server.crt`, `server.key`) with SANs matching the gRPC hostname/DNS endpoints agents connect to.
3. **JWT Ed25519 keypair** (`jwt-ed25519.key`, `jwt-ed25519.pub`) for EdDSA access tokens.
4. **Remediation Ed25519 keypair** (`remediation-ed25519.key`, `remediation-ed25519.pub`) for signing approved remediation jobs.

Example OpenSSL commands for generating the Ed25519 keypairs:

```bash
# JWT signing keypair
openssl genpkey -algorithm ED25519 -out jwt-ed25519.key
chmod 600 jwt-ed25519.key
openssl pkey -in jwt-ed25519.key -pubout -out jwt-ed25519.pub

# Remediation signing keypair
openssl genpkey -algorithm ED25519 -out remediation-ed25519.key
chmod 600 remediation-ed25519.key
openssl pkey -in remediation-ed25519.key -pubout -out remediation-ed25519.pub
```

Create the Kubernetes Secrets referenced by the Helm chart (`certsSecretName` and `secrets.existingSecretName`):

```bash
kubectl create namespace aegis

# Control-plane certs & Ed25519 keys mounted read-only at /etc/aegis/certs
kubectl -n aegis create secret generic aegis-tls-certs \
  --from-file=ca.crt=./ca.crt \
  --from-file=ca.key=./ca.key \
  --from-file=server.crt=./server.crt \
  --from-file=server.key=./server.key \
  --from-file=jwt-ed25519.key=./jwt-ed25519.key \
  --from-file=jwt-ed25519.pub=./jwt-ed25519.pub \
  --from-file=remediation-ed25519.key=./remediation-ed25519.key \
  --from-file=remediation-ed25519.pub=./remediation-ed25519.pub

# Runtime database URL (use aegis_app role, never aegis_migrator)
kubectl -n aegis create secret generic aegis-db-secret \
  --from-literal=DATABASE_URL='postgres://aegis_app:<STRONG_APP_PASSWORD>@postgres.aegis.svc:5432/aegis_fleetscope'

# Edge Ingress TLS cert/key
kubectl -n aegis create secret tls aegis-edge-tls \
  --cert=./edge.crt \
  --key=./edge.key
```

> **External PKI mode (`pkiMode: external`)**: When delegating agent certificate issuance to an external CA (such as cert-manager or HashiCorp Vault), set `config.pkiMode: external`. `ca.key` is not required in that mode.

### Step 4: Run Database Migrations

Before installing or upgrading the release, run `aegis-backend migrate` using `MIGRATOR_DATABASE_URL`:

```bash
kubectl -n aegis run aegis-migrate --rm -i --restart=Never \
  --image=ghcr.io/the-darknova/aegis-fleetscope-backend:3.0.0 \
  --env="AEGIS_ENV=production" \
  --env="MIGRATOR_DATABASE_URL=postgres://aegis_migrator:<STRONG_MIGRATOR_PASSWORD>@postgres.aegis.svc:5432/aegis_fleetscope" \
  --env="DATABASE_URL=postgres://aegis_app:<STRONG_APP_PASSWORD>@postgres.aegis.svc:5432/aegis_fleetscope" \
  --env="NATS_URL=nats://aegis-nats:4222" \
  --env="CA_CERT_PATH=/etc/aegis/certs/ca.crt" \
  --env="CA_KEY_PATH=/etc/aegis/certs/ca.key" \
  --env="SERVER_CERT_PATH=/etc/aegis/certs/server.crt" \
  --env="SERVER_KEY_PATH=/etc/aegis/certs/server.key" \
  --env="JWT_PRIVATE_KEY_PATH=/etc/aegis/certs/jwt-ed25519.key" \
  --env="JWT_PUBLIC_KEY_PATH=/etc/aegis/certs/jwt-ed25519.pub" \
  --env="REMEDIATION_SIGNING_KEY_ID=prod-ed25519-v1" \
  --env="REMEDIATION_SIGNING_KEY_PATH=/etc/aegis/certs/remediation-ed25519.key" \
  --env="REMEDIATION_PUBLIC_KEY_PATH=/etc/aegis/certs/remediation-ed25519.pub" \
  -- migrate
```

Note: `BackendConfig::from_env()` validates required production variables on startup even for `migrate`. Alternatively, run `sqlx migrate run --source packages/database/migrations` from a secured CI/CD runner with `DATABASE_URL` set to `aegis_migrator`.

### Step 5: Install the Helm Chart

Create a `values-prod.yaml` override based on [deploy/helm/aegis-fleetscope/values.yaml](../deploy/helm/aegis-fleetscope/values.yaml):

```yaml
backend:
  replicaCount: 2
  image:
    repository: ghcr.io/the-darknova/aegis-fleetscope-backend
    tag: "3.0.0"

worker:
  replicaCount: 2
  image:
    repository: ghcr.io/the-darknova/aegis-fleetscope-backend
    tag: "3.0.0"

dashboard:
  replicaCount: 2
  image:
    repository: ghcr.io/the-darknova/aegis-fleetscope-dashboard
    tag: "3.0.0"

config:
  aegisEnv: production
  natsUrl: "nats://aegis-nats:4222"
  pkiMode: internal
  remediationSigningKeyId: "prod-ed25519-v1"
  agentCertTtlDays: "7"
  oidcRedirectUrl: "https://aegis.example.com/auth/oidc/callback"

secrets:
  existingSecretName: "aegis-db-secret"

certsSecretName: aegis-tls-certs

ingress:
  enabled: true
  className: nginx
  host: aegis.example.com
  tlsSecretName: aegis-edge-tls
  annotations:
    nginx.ingress.kubernetes.io/ssl-redirect: "true"
    nginx.ingress.kubernetes.io/proxy-read-timeout: "3600"
    nginx.ingress.kubernetes.io/proxy-buffering: "off"
```

Install or upgrade the release:

```bash
helm upgrade --install aegis deploy/helm/aegis-fleetscope \
  -n aegis --create-namespace \
  -f values-prod.yaml
```

Note on agent gRPC exposure: The default Ingress routes HTTP traffic (`/api/v1` and `/`) only. Expose `aegis-backend` port `50051` (TCP passthrough, because Tonic terminates TLS 1.3 mTLS directly) via an internal LoadBalancer Service, Gateway API `TLSRoute`, or Ingress-Nginx TCP ConfigMap.

---

## 5. Endpoint Agent (`aegis-agent`) Installation

### Step 1: Build and Install the Binary & Scanners

Build a release binary from the repo root:

```bash
cargo build --release -p aegis-agent
install -m 0755 target/release/aegis-agent /usr/local/bin/aegis-agent
```

Install OpenSCAP (plus SCAP content datastreams) and Trivy on the target Linux host using your distribution's package manager (for example, `openscap-scanner` / `libopenscap25t64`, `scap-security-guide`, and `trivy`). Verify both binaries are on `PATH` or configure explicit paths (`oscap_bin`, `trivy_bin`).

### Step 2: Create Directories and Trust Anchor

```bash
install -d -m 0750 /etc/aegis-agent
install -d -m 0700 /var/lib/aegis-agent
install -m 0644 ca.crt /etc/aegis-agent/ca.crt
```

### Step 3: Create `/etc/aegis-agent/config.toml`

#### Option A: Token-Based CSR Enrollment (Default / Internal PKI)

```toml
server_endpoint = "https://grpc.aegis.example.com:50051"
ca_cert_path = "/etc/aegis-agent/ca.crt"
state_dir = "/var/lib/aegis-agent"
enrollment_mode = "token"
enrollment_token = "<ONE_TIME_OR_SCOPED_TOKEN>"
heartbeat_interval_secs = 15
inventory_interval_secs = 60
host_kind = "linux_host" # linux_host | container_host | k8s_node
oscap_bin = "oscap"
oscap_remediation_content = "/usr/share/xml/scap/ssg/content/ssg-ubuntu2404-ds.xml"
trivy_bin = "trivy"
```

After initial enrollment, the agent persists its private key (`0600`), signed leaf certificate, and remediation trust/nonce state under `state_dir` (`0700`). Subsequent restarts reuse the enrolled identity and auto-renew at 70% certificate lifetime.

#### Option B: Pre-Provisioned External mTLS Certificates

```toml
server_endpoint = "https://grpc.aegis.example.com:50051"
ca_cert_path = "/etc/aegis-agent/ca.crt"
state_dir = "/var/lib/aegis-agent"
enrollment_mode = "external"
external_client_cert_path = "/etc/aegis-agent/client.crt"
external_client_key_path = "/etc/aegis-agent/client.key"
heartbeat_interval_secs = 15
inventory_interval_secs = 60
host_kind = "linux_host"
```

The external client certificate must include a SPIFFE URI SAN matching `spiffe://aegis.local/org/<org_id>/agent/<agent_id>`.

Secure the config file (especially while it contains an enrollment token):

```bash
chmod 0600 /etc/aegis-agent/config.toml
```

### Step 4: Install the `systemd` Service Unit

Create `/etc/systemd/system/aegis-agent.service`:

```ini
[Unit]
Description=Aegis FleetScope Endpoint Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/aegis-agent --config /etc/aegis-agent/config.toml
Restart=on-failure
RestartSec=5s
StateDirectory=aegis-agent
StateDirectoryMode=0700
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

Enable and start the daemon:

```bash
systemctl daemon-reload
systemctl enable --now aegis-agent
systemctl status aegis-agent
journalctl -u aegis-agent -n 50 --no-pager
```

Note: Running OpenSCAP host compliance scans and allowlisted remediations (`sshd`, `sysctl`, `/etc/shadow` permissions) generally requires root privileges. If you only run read-only container/filesystem Trivy scans, run under a dedicated unprivileged account with read access to target artifacts.

---

## 6. Complete Configuration Reference

### Backend (`aegis-backend`) Environment Variables

Source: [apps/backend/src/config.rs](../apps/backend/src/config.rs)

| Variable | Required in Prod | Default (Dev) | Description |
| :--- | :---: | :--- | :--- |
| `AEGIS_ENV` | No | `dev` | `dev` / `development` or `prod` / `production`. Prod enforces strict config validation and blocks dev DB URL and `seed`. |
| `DATABASE_URL` | Yes | `postgres://aegis_app:aegis_app_dev@127.0.0.1:5432/aegis_fleetscope` | Runtime PostgreSQL URL (`aegis_app`, `NOBYPASSRLS`). |
| `MIGRATOR_DATABASE_URL` | No* | `postgres://aegis_migrator:aegis_migrator_dev@127.0.0.1:5432/aegis_fleetscope` | Schema owner URL used by `aegis-backend migrate` (falls back to `DATABASE_URL` if unset). |
| `NATS_URL` | Yes | `nats://127.0.0.1:4222` | NATS JetStream server URL. |
| `HTTP_BIND_ADDR` | No | `127.0.0.1:8080` | Axum REST & SSE listen address (`0.0.0.0:8080` in containers). |
| `GRPC_BIND_ADDR` | No | `127.0.0.1:50051` | Tonic TLS 1.3 mTLS listen address (`0.0.0.0:50051` in containers). |
| `PKI_MODE` | No | `internal` | `internal` (requires `CA_KEY_PATH`) or `external`. |
| `CA_CERT_PATH` | Yes | `deploy/certs/dev/ca.crt` | PEM Root CA certificate used to validate agent mTLS certs. |
| `CA_KEY_PATH` | If `internal` | `deploy/certs/dev/ca.key` | PEM Root CA private key for signing agent CSRs. |
| `SERVER_CERT_PATH` | Yes | `deploy/certs/dev/server.crt` | PEM TLS server certificate for Tonic gRPC listener. |
| `SERVER_KEY_PATH` | Yes | `deploy/certs/dev/server.key` | PEM TLS server private key for Tonic gRPC listener. |
| `JWT_PRIVATE_KEY_PATH` | Yes | `deploy/certs/dev/jwt-ed25519.key` | Ed25519 PKCS#8 private key for signing 15-minute access JWTs. |
| `JWT_PUBLIC_KEY_PATH` | Yes | `deploy/certs/dev/jwt-ed25519.pub` | Ed25519 SPKI public key for verifying access JWTs. |
| `REMEDIATION_SIGNING_KEY_ID` | Yes | `dev-ed25519-v1` | Key identifier (`kid`) embedded in signed remediation commands. |
| `REMEDIATION_SIGNING_KEY_PATH` | Yes | `deploy/certs/dev/remediation-ed25519.key` | Ed25519 PKCS#8 private key for signing approved remediations. |
| `REMEDIATION_PUBLIC_KEY_PATH` | Yes | `deploy/certs/dev/remediation-ed25519.pub` | Ed25519 SPKI public key corresponding to the signing key. |
| `AGENT_CERT_TTL_DAYS` | No | `7` | Validity window for issued agent certificates (`1` to `365`). |
| `OIDC_REDIRECT_URL` | No | `https://127.0.0.1:8443/auth/oidc/callback` | Browser OIDC callback URL registered with your IdP. |
| `AEGIS_DEV_OWNER_PASSWORD` | No | `AegisDev!2026` | Dev-only seed override for `owner@aegis.local`. |
| `AEGIS_DEV_ENROLL_TOKEN` | No | `aegis-dev-enroll-token` | Dev-only seed override for the initial enrollment token. |

### Dashboard (`apps/dashboard`) Environment Variables

| Variable | Scope | Description |
| :--- | :--- | :--- |
| `AEGIS_BACKEND_URL` | Server (`next.config.ts`) | Internal backend URL for Next.js API rewrites (e.g., `http://backend:8080`). |
| `NEXT_PUBLIC_API_BASE_URL` | Client (`src/lib/api.ts`) | Optional explicit browser API base URL. Leave unset when serving behind the same-origin Nginx edge proxy. |
| `HOSTNAME` | Server | Bind address for standalone server (`0.0.0.0` in Docker). |
| `PORT` | Server | HTTP port for standalone server (`3000`). |

### Agent (`aegis-agent`) Config Keys & Environment Overrides

Source: [apps/agent/src/config.rs](../apps/agent/src/config.rs) (env vars override TOML values):

| TOML Key | Environment Override | Default | Description |
| :--- | :--- | :--- | :--- |
| `server_endpoint` | `AEGIS_AGENT_SERVER_ENDPOINT` | `https://127.0.0.1:50051` | Must start with `https://` (TLS 1.3 mTLS). |
| `server_domain_override` | `AEGIS_AGENT_SERVER_DOMAIN` | unset | Optional TLS SNI / verification domain override. |
| `ca_cert_path` | `AEGIS_AGENT_CA_CERT_PATH` | `deploy/certs/dev/ca.crt` | Trusted Root CA certificate path. |
| `state_dir` | `AEGIS_AGENT_STATE_DIR` | `/var/lib/aegis-agent` | Persistent agent identity and nonce store (`0700`). |
| `enrollment_mode` | `AEGIS_AGENT_ENROLLMENT_MODE` | `token` | `token` or `external`. |
| `enrollment_token` | `AEGIS_AGENT_ENROLLMENT_TOKEN` | unset | Required for initial `token` enrollment. |
| `external_client_cert_path` | `AEGIS_AGENT_EXTERNAL_CERT_PATH` | unset | Required when `enrollment_mode = "external"`. |
| `external_client_key_path` | `AEGIS_AGENT_EXTERNAL_KEY_PATH` | unset | Required when `enrollment_mode = "external"`. |
| `heartbeat_interval_secs` | `AEGIS_AGENT_HEARTBEAT_INTERVAL_SECS` | `15` | Heartbeat frequency (`>= 1`). |
| `inventory_interval_secs` | `AEGIS_AGENT_INVENTORY_INTERVAL_SECS` | `60` | Host inventory reporting frequency (`>= 1`). |
| `host_kind` | `AEGIS_AGENT_HOST_KIND` | `linux_host` | `linux_host`, `container_host`, or `k8s_node`. |
| `hostname_override` | `AEGIS_AGENT_HOSTNAME` | unset | Overrides detected system hostname. |
| `oscap_bin` | `AEGIS_AGENT_OSCAP_BIN` | `oscap` | Path to OpenSCAP executable. |
| `oscap_remediation_content` | `AEGIS_AGENT_OSCAP_REMEDIATION_CONTENT` | `/usr/share/xml/scap/ssg/content/ssg-ubuntu2404-ds.xml` | SCAP datastream XML path used for `oscap_rule` remediation. |
| `trivy_bin` | `AEGIS_AGENT_TRIVY_BIN` | `trivy` | Path to Trivy executable. |

---

## 7. Post-Install Verification Checklist

Run these checks after bringing up the platform:

1. **Backend & Dependency Health**:
   ```bash
   curl -sfS --cacert deploy/certs/dev/ca.crt https://127.0.0.1:8443/api/v1/health
   # Expected: {"status":"ok","database_ok":true,"nats_ok":true}
   ```
2. **NATS Health**:
   ```bash
   curl -sfS http://127.0.0.1:8222/healthz
   ```
3. **TLS 1.3 Enforcement & Security Headers**:
   ```bash
   # TLS 1.3 must succeed
   openssl s_client -connect 127.0.0.1:8443 -tls1_3 -CAfile deploy/certs/dev/ca.crt </dev/null

   # TLS 1.2 must fail
   ! openssl s_client -connect 127.0.0.1:8443 -tls1_2 </dev/null

   # Verify security headers
   curl -sI --cacert deploy/certs/dev/ca.crt https://127.0.0.1:8443/api/v1/health
   ```
4. **Dashboard Login**:
   Open `https://127.0.0.1:8443` (or your production domain) and sign in with your owner credentials or configured OIDC provider.
5. **Agent Enrollment & Heartbeat**:
   Confirm the enrolled agent transitions to `online` on the Fleet page (`/`) with recent `last_seen_at` and populated OS/kernel metadata.
6. **End-to-End Verification (Optional, Computer Sandbox)**:
   ```bash
   make e2e
   ```

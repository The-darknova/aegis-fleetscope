#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
COMPOSE_FILE="${REPO_ROOT}/deploy/compose/docker-compose.yml"
COMPOSE="docker compose -f ${COMPOSE_FILE}"

SANDBOX_CONTAINER="${AEGIS_SANDBOX_CONTAINER:-agy-sandbox-desktop}"
SANDBOX_SHARED_HOST="${AEGIS_SANDBOX_SHARED_DIR:-/home/danny/.local/share/agy-computer-use/sandbox/shared}"
SANDBOX_E2E_HOST="${SANDBOX_SHARED_HOST}/aegis-e2e"
SANDBOX_ARTIFACTS_HOST="${SANDBOX_SHARED_HOST}/aegis-e2e-artifacts"
SANDBOX_E2E_CTR="/home/sandbox/shared/aegis-e2e"
SANDBOX_ARTIFACTS_CTR="/home/sandbox/shared/aegis-e2e-artifacts"

TRIVY_CACHE_DIR="${AEGIS_TRIVY_CACHE_DIR:-${HOME}/.cache/trivy}"
OSCAP_IMAGE="aegis-e2e-oscap:tmp"

E2E_BACKEND_CTR="aegis-e2e-backend"
E2E_WORKER_CTR="aegis-e2e-worker"
E2E_DASHBOARD_CTR="aegis-e2e-dashboard"
E2E_NGINX_CTR="aegis-e2e-nginx"
E2E_OIDC_CTR="aegis-e2e-oidc"
E2E_CONTAINERS=("${E2E_NGINX_CTR}" "${E2E_DASHBOARD_CTR}" "${E2E_WORKER_CTR}" "${E2E_BACKEND_CTR}" "${E2E_OIDC_CTR}")

E2E_TMP="$(mktemp -d /tmp/aegis-e2e.XXXXXX)"
AGENT_PID=""
E2E_STATUS=1

dump_logs() {
  echo "=== E2E FAILURE DIAGNOSTICS ==="
  for ctr in "${E2E_CONTAINERS[@]}"; do
    if docker inspect "${ctr}" >/dev/null 2>&1; then
      echo "--- docker logs ${ctr} (tail 50) ---"
      docker logs --tail 50 "${ctr}" 2>&1 || true
    fi
  done
  if [[ -f "${E2E_TMP}/agent.log" ]]; then
    echo "--- agent.log (tail 50) ---"
    tail -n 50 "${E2E_TMP}/agent.log" || true
  fi
}

cleanup() {
  set +e
  if [[ "${E2E_STATUS}" -ne 0 ]]; then
    dump_logs
  fi
  if [[ -n "${AGENT_PID}" ]] && kill -0 "${AGENT_PID}" 2>/dev/null; then
    kill "${AGENT_PID}" 2>/dev/null || true
    wait "${AGENT_PID}" 2>/dev/null || true
  fi
  docker rm -f "${E2E_CONTAINERS[@]}" >/dev/null 2>&1 || true
  ${COMPOSE} --profile edge --profile full --profile oidc --profile e2e down >/dev/null 2>&1 || true
  docker rmi -f "${OSCAP_IMAGE}" >/dev/null 2>&1 || true
  rm -rf "${E2E_TMP}"
}
trap cleanup EXIT

if [[ "$(docker inspect -f '{{.State.Running}}' "${SANDBOX_CONTAINER}" 2>/dev/null || echo false)" != "true" ]]; then
  echo "ERROR: computer sandbox container '${SANDBOX_CONTAINER}' is not running." >&2
  exit 1
fi

SANDBOX_GATEWAY="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.Gateway}}{{end}}' "${SANDBOX_CONTAINER}" | head -n1)"
if [[ -z "${SANDBOX_GATEWAY}" ]]; then
  SANDBOX_GATEWAY="172.24.0.1"
fi

echo "[1/8] Generating dev certs and building Rust binaries + dashboard..."
"${REPO_ROOT}/deploy/scripts/gen-dev-certs.sh"
cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" -p aegis-backend -p aegis-agent
pnpm --dir "${REPO_ROOT}/apps/dashboard" build
rm -rf "${REPO_ROOT}/apps/dashboard/.next/standalone/apps/dashboard/.next/static"
cp -R "${REPO_ROOT}/apps/dashboard/.next/static" "${REPO_ROOT}/apps/dashboard/.next/standalone/apps/dashboard/.next/static"

echo "[2/8] Preparing isolated OpenSCAP/Trivy fixtures and containerized wrappers..."
mkdir -p "${E2E_TMP}/scap" "${E2E_TMP}/trivy-target" "${E2E_TMP}/bin" "${TRIVY_CACHE_DIR}"
install -d -m 700 "${E2E_TMP}/agent-state"

cat > "${E2E_TMP}/scap/min.xccdf.xml" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf_org.aegis_benchmark_test">
  <status date="2026-12-24">draft</status>
  <title>Aegis E2E Benchmark</title>
  <version>1.0</version>
  <Profile id="xccdf_org.aegis_profile_baseline">
    <title>Baseline</title>
    <select idref="xccdf_org.aegis_rule_etc_passwd_exists" selected="true"/>
    <select idref="xccdf_org.aegis_rule_missing_file" selected="true"/>
  </Profile>
  <Rule id="xccdf_org.aegis_rule_etc_passwd_exists" selected="true" severity="medium">
    <title>Verify /etc/passwd exists</title>
    <check system="http://oval.mitre.org/XMLSchema/oval-definitions-5">
      <check-content-ref href="min.oval.xml" name="oval:aegis:def:1"/>
    </check>
  </Rule>
  <Rule id="xccdf_org.aegis_rule_missing_file" selected="true" severity="high">
    <title>Verify /nonexistent-aegis-check exists</title>
    <check system="http://oval.mitre.org/XMLSchema/oval-definitions-5">
      <check-content-ref href="min.oval.xml" name="oval:aegis:def:2"/>
    </check>
  </Rule>
</Benchmark>
EOF

cat > "${E2E_TMP}/scap/min.oval.xml" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
                  xmlns:unix="http://oval.mitre.org/XMLSchema/oval-definitions-5#unix"
                  xmlns:oval="http://oval.mitre.org/XMLSchema/oval-common-5">
  <generator>
    <oval:product_name>Aegis</oval:product_name>
    <oval:schema_version>5.11</oval:schema_version>
    <oval:timestamp>2026-12-24T08:00:00Z</oval:timestamp>
  </generator>
  <definitions>
    <definition id="oval:aegis:def:1" version="1" class="compliance">
      <metadata><title>/etc/passwd exists</title><description>/etc/passwd</description></metadata>
      <criteria><criterion test_ref="oval:aegis:tst:1"/></criteria>
    </definition>
    <definition id="oval:aegis:def:2" version="1" class="compliance">
      <metadata><title>missing file</title><description>missing</description></metadata>
      <criteria><criterion test_ref="oval:aegis:tst:2"/></criteria>
    </definition>
  </definitions>
  <tests>
    <unix:file_test id="oval:aegis:tst:1" version="1" check="all" comment="passwd">
      <unix:object object_ref="oval:aegis:obj:1"/>
    </unix:file_test>
    <unix:file_test id="oval:aegis:tst:2" version="1" check="all" comment="missing">
      <unix:object object_ref="oval:aegis:obj:2"/>
    </unix:file_test>
  </tests>
  <objects>
    <unix:file_object id="oval:aegis:obj:1" version="1"><unix:filepath>/etc/passwd</unix:filepath></unix:file_object>
    <unix:file_object id="oval:aegis:obj:2" version="1"><unix:filepath>/nonexistent-aegis-check</unix:filepath></unix:file_object>
  </objects>
</oval_definitions>
EOF

cat > "${E2E_TMP}/trivy-target/package-lock.json" <<'EOF'
{
  "name": "aegis-vuln-sample",
  "version": "1.0.0",
  "lockfileVersion": 2,
  "requires": true,
  "packages": {
    "node_modules/lodash": {
      "version": "4.17.15",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"
    }
  },
  "dependencies": {
    "lodash": { "version": "4.17.15" }
  }
}
EOF

cat > "${E2E_TMP}/Dockerfile.oscap" <<'EOF'
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openscap-scanner && rm -rf /var/lib/apt/lists/*
EOF
docker build -q -t "${OSCAP_IMAGE}" -f "${E2E_TMP}/Dockerfile.oscap" "${E2E_TMP}" >/dev/null

cat > "${E2E_TMP}/bin/oscap" <<EOF
#!/bin/sh
exec docker run --rm -v "${E2E_TMP}:${E2E_TMP}" "${OSCAP_IMAGE}" oscap "\$@"
EOF
chmod 755 "${E2E_TMP}/bin/oscap"

cat > "${E2E_TMP}/bin/trivy" <<EOF
#!/bin/sh
exec docker run --rm -v "${E2E_TMP}:${E2E_TMP}" -v "${TRIVY_CACHE_DIR}:/root/.cache" ghcr.io/aquasecurity/trivy:latest "\$@"
EOF
chmod 755 "${E2E_TMP}/bin/trivy"

# Pre-warm Trivy vulnerability DB cache cleanly before UI tests start
"${E2E_TMP}/bin/trivy" fs --format json --quiet "${E2E_TMP}/trivy-target" >/dev/null

echo "[3/8] Starting PostgreSQL + NATS, running clean migrations & seed..."
docker rm -f "${E2E_CONTAINERS[@]}" >/dev/null 2>&1 || true
${COMPOSE} --profile edge --profile full --profile oidc --profile e2e down -v >/dev/null 2>&1 || true
${COMPOSE} up -d --wait postgres nats

COMPOSE_NET="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}' aegis-postgres)"

for _ in $(seq 1 30); do
  if MIGRATOR_DATABASE_URL="postgres://aegis_migrator:aegis_migrator_dev@127.0.0.1:5432/aegis_fleetscope" \
    "${REPO_ROOT}/target/debug/aegis-backend" migrate >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
MIGRATOR_DATABASE_URL="postgres://aegis_migrator:aegis_migrator_dev@127.0.0.1:5432/aegis_fleetscope" \
  "${REPO_ROOT}/target/debug/aegis-backend" migrate

AEGIS_ENV=dev \
  DATABASE_URL="postgres://aegis_app:aegis_app_dev@127.0.0.1:5432/aegis_fleetscope" \
  "${REPO_ROOT}/target/debug/aegis-backend" seed

echo "[4/8] Starting backend (serve + worker) and Next.js dashboard on compose network..."
docker run -d --name "${E2E_BACKEND_CTR}" \
  --network "${COMPOSE_NET}" --network-alias backend \
  -p 127.0.0.1:8080:8080 \
  -p 127.0.0.1:50051:50051 \
  -v "${REPO_ROOT}/target/debug/aegis-backend:/usr/local/bin/aegis-backend:ro" \
  -v "${REPO_ROOT}/deploy/certs/dev:/etc/aegis/certs:ro" \
  -e AEGIS_ENV=dev \
  -e DATABASE_URL="postgres://aegis_app:aegis_app_dev@postgres:5432/aegis_fleetscope" \
  -e NATS_URL="nats://nats:4222" \
  -e HTTP_BIND_ADDR="0.0.0.0:8080" \
  -e GRPC_BIND_ADDR="0.0.0.0:50051" \
  -e CA_CERT_PATH="/etc/aegis/certs/ca.crt" \
  -e CA_KEY_PATH="/etc/aegis/certs/ca.key" \
  -e SERVER_CERT_PATH="/etc/aegis/certs/server.crt" \
  -e SERVER_KEY_PATH="/etc/aegis/certs/server.key" \
  -e JWT_PRIVATE_KEY_PATH="/etc/aegis/certs/jwt-ed25519.key" \
  -e JWT_PUBLIC_KEY_PATH="/etc/aegis/certs/jwt-ed25519.pub" \
  -e REMEDIATION_SIGNING_KEY_ID="dev-ed25519-v1" \
  -e REMEDIATION_SIGNING_KEY_PATH="/etc/aegis/certs/remediation-ed25519.key" \
  -e REMEDIATION_PUBLIC_KEY_PATH="/etc/aegis/certs/remediation-ed25519.pub" \
  -e OIDC_REDIRECT_URL="https://${SANDBOX_GATEWAY}:8443/auth/oidc/callback" \
  ubuntu:24.04 /usr/local/bin/aegis-backend serve >/dev/null

docker run -d --name "${E2E_WORKER_CTR}" \
  --network "${COMPOSE_NET}" \
  -v "${REPO_ROOT}/target/debug/aegis-backend:/usr/local/bin/aegis-backend:ro" \
  -v "${REPO_ROOT}/deploy/certs/dev:/etc/aegis/certs:ro" \
  -e AEGIS_ENV=dev \
  -e DATABASE_URL="postgres://aegis_app:aegis_app_dev@postgres:5432/aegis_fleetscope" \
  -e NATS_URL="nats://nats:4222" \
  -e CA_CERT_PATH="/etc/aegis/certs/ca.crt" \
  -e CA_KEY_PATH="/etc/aegis/certs/ca.key" \
  -e SERVER_CERT_PATH="/etc/aegis/certs/server.crt" \
  -e SERVER_KEY_PATH="/etc/aegis/certs/server.key" \
  -e JWT_PRIVATE_KEY_PATH="/etc/aegis/certs/jwt-ed25519.key" \
  -e JWT_PUBLIC_KEY_PATH="/etc/aegis/certs/jwt-ed25519.pub" \
  -e REMEDIATION_SIGNING_KEY_ID="dev-ed25519-v1" \
  -e REMEDIATION_SIGNING_KEY_PATH="/etc/aegis/certs/remediation-ed25519.key" \
  -e REMEDIATION_PUBLIC_KEY_PATH="/etc/aegis/certs/remediation-ed25519.pub" \
  ubuntu:24.04 /usr/local/bin/aegis-backend worker >/dev/null

docker run -d --name "${E2E_DASHBOARD_CTR}" \
  --network "${COMPOSE_NET}" --network-alias dashboard \
  -p 127.0.0.1:3000:3000 \
  -v "${REPO_ROOT}/apps/dashboard/.next/standalone:/app:ro" \
  -w /app \
  -e NODE_ENV=production \
  -e HOSTNAME=0.0.0.0 \
  -e PORT=3000 \
  -e AEGIS_BACKEND_URL="http://backend:8080" \
  node:22-alpine node /app/apps/dashboard/server.js >/dev/null

for _ in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:8080/api/v1/health >/dev/null 2>&1 && curl -fsS http://127.0.0.1:3000/login >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done
curl -fsS http://127.0.0.1:8080/api/v1/health >/dev/null
curl -fsS http://127.0.0.1:3000/login >/dev/null

echo "[5/8] Starting Nginx TLS 1.3 edge and mock-oauth2-server..."
sed \
  -e 's/host\.docker\.internal:8080/backend:8080/g' \
  -e 's/host\.docker\.internal:3000/dashboard:3000/g' \
  "${REPO_ROOT}/deploy/nginx/nginx.conf" > "${E2E_TMP}/nginx.e2e.conf"

docker run -d --name "${E2E_NGINX_CTR}" \
  --network "${COMPOSE_NET}" \
  -p 0.0.0.0:8443:443 \
  -v "${E2E_TMP}/nginx.e2e.conf:/etc/nginx/nginx.conf:ro" \
  -v "${REPO_ROOT}/deploy/certs/dev:/etc/nginx/certs:ro" \
  nginx:1.27-alpine >/dev/null

docker run -d --name "${E2E_OIDC_CTR}" \
  --network "${COMPOSE_NET}" --network-alias aegis-oidc.local \
  -p 0.0.0.0:8089:8089 \
  -e SERVER_PORT=8089 \
  -e 'JSON_CONFIG={"interactiveLogin":true,"httpServer":"NettyWrapper"}' \
  ghcr.io/navikt/mock-oauth2-server:2.1.10 >/dev/null

for _ in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:8089/default/.well-known/openid-configuration >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done
curl -fsS http://127.0.0.1:8089/default/.well-known/openid-configuration >/dev/null

echo "[6/8] Starting real aegis-agent (mTLS enrollment + containerized oscap/trivy)..."
AEGIS_AGENT_SERVER_ENDPOINT="https://127.0.0.1:50051" \
  AEGIS_AGENT_CA_CERT_PATH="${REPO_ROOT}/deploy/certs/dev/ca.crt" \
  AEGIS_AGENT_STATE_DIR="${E2E_TMP}/agent-state" \
  AEGIS_AGENT_ENROLLMENT_TOKEN="aegis-dev-enroll-token" \
  AEGIS_AGENT_HOSTNAME="e2e-linux-host-01" \
  AEGIS_AGENT_HEARTBEAT_INTERVAL_SECS=2 \
  AEGIS_AGENT_INVENTORY_INTERVAL_SECS=5 \
  AEGIS_AGENT_OSCAP_BIN="${E2E_TMP}/bin/oscap" \
  AEGIS_AGENT_OSCAP_REMEDIATION_CONTENT="${E2E_TMP}/scap/min.xccdf.xml" \
  AEGIS_AGENT_TRIVY_BIN="${E2E_TMP}/bin/trivy" \
  "${REPO_ROOT}/target/debug/aegis-agent" >"${E2E_TMP}/agent.log" 2>&1 &
AGENT_PID=$!

for _ in $(seq 1 60); do
  if [[ -s "${E2E_TMP}/agent-state/agent.crt" ]]; then
    break
  fi
  sleep 0.5
done
if [[ ! -s "${E2E_TMP}/agent-state/agent.crt" ]]; then
  echo "ERROR: aegis-agent did not complete enrollment in time." >&2
  exit 1
fi
sleep 1

echo "[7/8] Staging Playwright E2E runner and verifying TLS 1.3 from computer sandbox..."
mkdir -p "${SANDBOX_E2E_HOST}/e2e" "${SANDBOX_ARTIFACTS_HOST}/screenshots" "${SANDBOX_ARTIFACTS_HOST}/report" "${SANDBOX_ARTIFACTS_HOST}/test-results"
find "${SANDBOX_ARTIFACTS_HOST}" -type f -delete 2>/dev/null || true

cp "${REPO_ROOT}/deploy/certs/dev/ca.crt" "${SANDBOX_E2E_HOST}/ca.crt"
cp "${REPO_ROOT}/apps/dashboard/playwright.config.ts" "${SANDBOX_E2E_HOST}/playwright.config.ts"
cp -R "${REPO_ROOT}/apps/dashboard/e2e/." "${SANDBOX_E2E_HOST}/e2e/"

PLAYWRIGHT_VERSION="1.55.1"
INSTALLED_PW_VERSION="$(node -e "try{console.log(require('${SANDBOX_E2E_HOST}/node_modules/@playwright/test/package.json').version)}catch{}" 2>/dev/null || true)"
if [[ "${INSTALLED_PW_VERSION}" != "${PLAYWRIGHT_VERSION}" ]]; then
  rm -rf "${SANDBOX_E2E_HOST}/node_modules"
  cat > "${SANDBOX_E2E_HOST}/package.json" <<EOF
{
  "name": "aegis-e2e-runner",
  "private": true,
  "dependencies": {
    "@playwright/test": "${PLAYWRIGHT_VERSION}"
  }
}
EOF
  cat > "${SANDBOX_E2E_HOST}/.npmrc" <<'EOF'
node-linker=hoisted
ignore-scripts=true
EOF
  PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 pnpm --dir "${SANDBOX_E2E_HOST}" install --no-lockfile >/dev/null
fi
chmod -R a+rX "${SANDBOX_E2E_HOST}"
chmod -R 777 "${SANDBOX_ARTIFACTS_HOST}"

docker exec -u sandbox "${SANDBOX_CONTAINER}" \
  curl -fsS --cacert "${SANDBOX_E2E_CTR}/ca.crt" --tlsv1.3 "https://${SANDBOX_GATEWAY}:8443/api/v1/health" >/dev/null

AEGIS_SERVER_SPKI="$(openssl x509 -in "${REPO_ROOT}/deploy/certs/dev/server.crt" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)"

echo "[8/8] Running Playwright E2E suite inside computer sandbox (${SANDBOX_CONTAINER}, DISPLAY=:99)..."
docker exec -u sandbox \
  -e DISPLAY=:99 \
  -e NODE_EXTRA_CA_CERTS="${SANDBOX_E2E_CTR}/ca.crt" \
  -e AEGIS_SERVER_SPKI="${AEGIS_SERVER_SPKI}" \
  -e AEGIS_CHROMIUM_HOST_RULES="MAP aegis-oidc.local ${SANDBOX_GATEWAY}" \
  -e E2E_BASE_URL="https://${SANDBOX_GATEWAY}:8443" \
  -e E2E_SCREENSHOT_DIR="${SANDBOX_ARTIFACTS_CTR}/screenshots" \
  -e E2E_REPORT_DIR="${SANDBOX_ARTIFACTS_CTR}/report" \
  -e E2E_JSON_REPORT="${SANDBOX_ARTIFACTS_CTR}/report.json" \
  -e E2E_RESULTS_DIR="${SANDBOX_ARTIFACTS_CTR}/test-results" \
  -e AEGIS_E2E_XCCDF_PATH="${E2E_TMP}/scap/min.xccdf.xml" \
  -e AEGIS_E2E_TRIVY_TARGET="${E2E_TMP}/trivy-target" \
  -e AEGIS_E2E_AGENT_HOSTNAME="e2e-linux-host-01" \
  -e AEGIS_E2E_OIDC_ISSUER="http://aegis-oidc.local:8089/default" \
  "${SANDBOX_CONTAINER}" \
  node "${SANDBOX_E2E_CTR}/node_modules/@playwright/test/cli.js" test \
    --config "${SANDBOX_E2E_CTR}/playwright.config.ts"

E2E_STATUS=0
echo "E2E suite passed. Artifacts captured at ${SANDBOX_ARTIFACTS_HOST}"

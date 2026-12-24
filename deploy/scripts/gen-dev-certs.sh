#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT_DIR="${AEGIS_DEV_CERTS_DIR:-${REPO_ROOT}/deploy/certs/dev}"

FORCE=0
if [[ "${1:-}" == "--force" ]]; then
  FORCE=1
fi

install -d -m 700 "${OUT_DIR}"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

required_files=(
  "${OUT_DIR}/ca.key"
  "${OUT_DIR}/ca.crt"
  "${OUT_DIR}/server.key"
  "${OUT_DIR}/server.crt"
  "${OUT_DIR}/agent-test.key"
  "${OUT_DIR}/agent-test.crt"
  "${OUT_DIR}/jwt-ed25519.key"
  "${OUT_DIR}/jwt-ed25519.pub"
  "${OUT_DIR}/remediation-ed25519.key"
  "${OUT_DIR}/remediation-ed25519.pub"
)

all_present=1
for f in "${required_files[@]}"; do
  if [[ ! -s "${f}" ]]; then
    all_present=0
    break
  fi
done

if [[ "${FORCE}" -eq 0 && "${all_present}" -eq 1 ]]; then
  echo "Dev certificates and Ed25519 keys already exist in ${OUT_DIR} (pass --force to regenerate)."
  exit 0
fi

echo "Generating dev CA, TLS/mTLS certificates, and Ed25519 keypairs in ${OUT_DIR}..."

# 1. Dev Root CA (ECDSA P-256)
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "${OUT_DIR}/ca.key" 2>/dev/null
chmod 600 "${OUT_DIR}/ca.key"

cat > "${TMP_DIR}/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
O = Aegis FleetScope Dev
CN = Aegis FleetScope Dev Root CA

[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
EOF

openssl req -x509 -new -nodes -key "${OUT_DIR}/ca.key" -sha256 -days 3650 \
  -config "${TMP_DIR}/ca.cnf" -extensions v3_ca -out "${OUT_DIR}/ca.crt"

# 2. Server TLS cert (Backend gRPC + Nginx edge SANs)
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "${OUT_DIR}/server.key" 2>/dev/null
chmod 600 "${OUT_DIR}/server.key"

cat > "${TMP_DIR}/server.cnf" <<'EOF'
[req]
distinguished_name = dn
req_extensions = v3_server
prompt = no

[dn]
O = Aegis FleetScope Dev
CN = aegis-backend

[v3_server]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = localhost
DNS.2 = backend
DNS.3 = nginx
DNS.4 = host.docker.internal
IP.1 = 127.0.0.1
IP.2 = 172.24.0.1
EOF

openssl req -new -key "${OUT_DIR}/server.key" -config "${TMP_DIR}/server.cnf" -out "${TMP_DIR}/server.csr"
openssl x509 -req -in "${TMP_DIR}/server.csr" -CA "${OUT_DIR}/ca.crt" -CAkey "${OUT_DIR}/ca.key" \
  -CAcreateserial -CAserial "${TMP_DIR}/ca.srl" -out "${OUT_DIR}/server.crt" -days 365 -sha256 \
  -extfile "${TMP_DIR}/server.cnf" -extensions v3_server 2>/dev/null

# 3. Test Agent mTLS cert with SPIFFE SAN URI
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "${OUT_DIR}/agent-test.key" 2>/dev/null
chmod 600 "${OUT_DIR}/agent-test.key"

cat > "${TMP_DIR}/agent-test.cnf" <<'EOF'
[req]
distinguished_name = dn
req_extensions = v3_agent
prompt = no

[dn]
O = Aegis FleetScope Dev
CN = aegis-agent-test

[v3_agent]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
subjectAltName = URI:spiffe://aegis.local/org/00000000-0000-0000-0000-000000000001/agent/00000000-0000-0000-0000-000000000002
EOF

openssl req -new -key "${OUT_DIR}/agent-test.key" -config "${TMP_DIR}/agent-test.cnf" -out "${TMP_DIR}/agent-test.csr"
openssl x509 -req -in "${TMP_DIR}/agent-test.csr" -CA "${OUT_DIR}/ca.crt" -CAkey "${OUT_DIR}/ca.key" \
  -CAserial "${TMP_DIR}/ca.srl" -out "${OUT_DIR}/agent-test.crt" -days 30 -sha256 \
  -extfile "${TMP_DIR}/agent-test.cnf" -extensions v3_agent 2>/dev/null

# 4. Ed25519 JWT signing keypair
openssl genpkey -algorithm ED25519 -out "${OUT_DIR}/jwt-ed25519.key" 2>/dev/null
chmod 600 "${OUT_DIR}/jwt-ed25519.key"
openssl pkey -in "${OUT_DIR}/jwt-ed25519.key" -pubout -out "${OUT_DIR}/jwt-ed25519.pub"

# 5. Ed25519 Remediation signing keypair
openssl genpkey -algorithm ED25519 -out "${OUT_DIR}/remediation-ed25519.key" 2>/dev/null
chmod 600 "${OUT_DIR}/remediation-ed25519.key"
openssl pkey -in "${OUT_DIR}/remediation-ed25519.key" -pubout -out "${OUT_DIR}/remediation-ed25519.pub"

# Verify chain
openssl verify -CAfile "${OUT_DIR}/ca.crt" "${OUT_DIR}/server.crt" "${OUT_DIR}/agent-test.crt"

echo "Dev certificates and keys ready in ${OUT_DIR}."

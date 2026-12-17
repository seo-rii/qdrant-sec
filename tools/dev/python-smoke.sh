#!/usr/bin/env bash
# Build the Python binding (crates/sec-client-py) with maturin into a virtualenv, start a
# dev-mode qdrant-sec service (in-memory store) and run the binding's smoke test against it.
#
#   tools/dev/python-smoke.sh [WORKDIR]      (default: target/python-smoke)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="${1:-${ROOT}/target/python-smoke}"
mkdir -p "${WORK}"
WORK="$(cd "${WORK}" && pwd)"

python3 -m venv "${WORK}/venv"
"${WORK}/venv/bin/pip" install -q --disable-pip-version-check "maturin>=1.5,<2"
rm -rf "${WORK}/wheels"
"${WORK}/venv/bin/maturin" build -q --release -m "${ROOT}/crates/sec-client-py/Cargo.toml" \
  -o "${WORK}/wheels"
"${WORK}/venv/bin/pip" install -q --disable-pip-version-check --force-reinstall "${WORK}"/wheels/*.whl

cargo build -q --release -p sec-service --bin qdrant-sec --manifest-path "${ROOT}/Cargo.toml"
BIN="${ROOT}/target/release/qdrant-sec"
rm -f "${WORK}/authority.key" "${WORK}/nonce.floor"
authority="$("${BIN}" admin gen-authority-key --out "${WORK}/authority.key" --key-id authority-1)"
token="py-smoke-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
token_sha="$(printf '%s' "${token}" | "${BIN}" admin token-hash)"
port="${SEC_PY_PORT:-18087}"
cat >"${WORK}/service.toml" <<TOML
dev_mode = true
[listen]
rest = "127.0.0.1:${port}"
[database]
backend = "mem"
[authority]
key_id = "authority-1"
signing_key_file = "${WORK}/authority.key"
[audit]
path = "${WORK}/audit.log"
[[auth.tokens]]
token_sha256 = "${token_sha}"
tenant_id = "tenant-a"
subject = "python-smoke"
permissions = ["create", "write_data", "search", "read_ciphertext", "delete"]
TOML
"${BIN}" serve --config "${WORK}/service.toml" >"${WORK}/service.log" 2>&1 &
pid=$!
trap 'kill ${pid} 2>/dev/null || true' EXIT
for _ in $(seq 1 100); do
  if curl -fsS --noproxy '*' "http://127.0.0.1:${port}/healthz" >/dev/null 2>&1; then break; fi
  sleep 0.1
done
SEC_PY_SERVICE_URL="http://127.0.0.1:${port}" SEC_PY_TOKEN="${token}" \
SEC_PY_AUTHORITY="${authority}" SEC_REQUIRE_SERVICE=1 \
  "${WORK}/venv/bin/python" -I "${ROOT}/crates/sec-client-py/tests/test_smoke.py"

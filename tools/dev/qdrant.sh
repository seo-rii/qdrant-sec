#!/usr/bin/env bash
# Download (pinned + checksum-verified) and run the unmodified Qdrant release used by
# the v2 integration tests.  Usage: tools/dev/qdrant.sh [install|start|stop|env] [DIR]
set -euo pipefail

QDRANT_VERSION="v1.20.2"
QDRANT_COMMIT="23065a0bf6857c3e5da45f6c8939cc746cc0580e"
QDRANT_ASSET="qdrant-x86_64-unknown-linux-musl.tar.gz"
QDRANT_TGZ_SHA256="7c3e956b97830a9faa6391540330380c2fa4aa2f92df99bd8d1880a703b922af"
QDRANT_BIN_SHA256="315342e8f783935932e8672c06fcc1a13903c819a82f1263765c3f00a831d893"

cmd="${1:-start}"
dir="${2:-${QDRANT_DEV_DIR:-$PWD/.dev/qdrant}}"
port="${QDRANT_HTTP_PORT:-6333}"
grpc_port="${QDRANT_GRPC_PORT:-6334}"
api_key="${QDRANT_API_KEY:-dev-qdrant-key}"

install() {
  mkdir -p "$dir"
  if [[ -x "$dir/qdrant" ]] && echo "$QDRANT_BIN_SHA256  $dir/qdrant" | sha256sum -c --status; then
    return
  fi
  local url="https://github.com/qdrant/qdrant/releases/download/${QDRANT_VERSION}/${QDRANT_ASSET}"
  curl -fsSL --retry 4 -o "$dir/qdrant.tgz" "$url"
  echo "$QDRANT_TGZ_SHA256  $dir/qdrant.tgz" | sha256sum -c -
  tar -xzf "$dir/qdrant.tgz" -C "$dir"
  echo "$QDRANT_BIN_SHA256  $dir/qdrant" | sha256sum -c -
  rm -f "$dir/qdrant.tgz"
}

start() {
  install
  mkdir -p "$dir/storage" "$dir/snapshots"
  if curl -fsS -H "api-key: $api_key" "http://127.0.0.1:$port/" >/dev/null 2>&1; then
    echo "qdrant already running on :$port"; return
  fi
  (cd "$dir" && QDRANT__SERVICE__API_KEY="$api_key" \
    QDRANT__SERVICE__HTTP_PORT="$port" QDRANT__SERVICE__GRPC_PORT="$grpc_port" \
    QDRANT__STORAGE__STORAGE_PATH="$dir/storage" QDRANT__STORAGE__SNAPSHOTS_PATH="$dir/snapshots" \
    QDRANT__TELEMETRY_DISABLED=true nohup ./qdrant >"$dir/qdrant.log" 2>&1 & echo $! >"$dir/qdrant.pid")
  for _ in $(seq 1 60); do
    if body=$(curl -fsS -H "api-key: $api_key" "http://127.0.0.1:$port/" 2>/dev/null); then
      echo "$body" | grep -q "\"commit\":\"$QDRANT_COMMIT\"" || { echo "unexpected qdrant build: $body" >&2; exit 1; }
      echo "qdrant $QDRANT_VERSION ready on :$port"; return
    fi
    sleep 1
  done
  echo "qdrant did not start; see $dir/qdrant.log" >&2; exit 1
}

stop() {
  [[ -f "$dir/qdrant.pid" ]] && kill "$(cat "$dir/qdrant.pid")" 2>/dev/null || true
  rm -f "$dir/qdrant.pid"
}

case "$cmd" in
  install) install ;;
  start) start ;;
  stop) stop ;;
  env) echo "export SEC_TEST_QDRANT_URL=http://127.0.0.1:$port SEC_TEST_QDRANT_API_KEY=$api_key" ;;
  *) echo "usage: $0 [install|start|stop|env] [DIR]" >&2; exit 2 ;;
esac

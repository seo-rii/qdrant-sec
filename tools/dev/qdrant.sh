#!/usr/bin/env bash
# Download (pinned + checksum-verified) and run the unmodified Qdrant release used by
# the v2 integration tests.  Usage: tools/dev/qdrant.sh [install|start|stop|env] [DIR]
#
#   QDRANT_HTTP_PORT (6333), QDRANT_GRPC_PORT (6334), QDRANT_API_KEY (dev-qdrant-key),
#   QDRANT_HOST (127.0.0.1: the dev instance listens on loopback only; its key is public)
#
# `start` runs Qdrant in its own session with stdin/stdout/stderr detached (log: DIR/qdrant.log),
# so piping this script's output does not hang, and records Qdrant's own pid in DIR/qdrant.pid.
# `stop` signals that pid only if it is still this Qdrant binary and waits for it to exit.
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
host="${QDRANT_HOST:-127.0.0.1}"

for p in "$port" "$grpc_port"; do
  [[ "$p" =~ ^[0-9]+$ ]] || { echo "invalid port: $p" >&2; exit 2; }
done
mkdir -p "$dir"
dir="$(cd "$dir" && pwd -P)"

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

# Pid from the pid file if that process is still the Qdrant binary of DIR; empty otherwise.
running_pid() {
  local pid exe
  [[ -f "$dir/qdrant.pid" ]] || return 0
  pid="$(cat "$dir/qdrant.pid")"
  [[ "$pid" =~ ^[0-9]+$ ]] || return 0
  exe="$(readlink "/proc/$pid/exe" 2>/dev/null || true)"
  if [[ "$exe" == "$dir/qdrant" ]]; then
    echo "$pid"
  fi
}

start() {
  install
  mkdir -p "$dir/storage" "$dir/snapshots"
  local pid
  pid="$(running_pid)"
  if [[ -n "$pid" ]]; then
    echo "qdrant already running on :$port (pid $pid)"; return
  fi
  rm -f "$dir/qdrant.pid"
  if curl -fsS -o /dev/null "http://127.0.0.1:$port/" 2>/dev/null; then
    echo "port $port is already served by another process (not started from $dir)" >&2; exit 1
  fi
  # The subshell execs Qdrant, so $! is Qdrant's pid. setsid detaches it from the caller's
  # session; all three standard streams are redirected, so it holds none of the caller's pipes.
  (
    cd "$dir"
    export QDRANT__SERVICE__API_KEY="$api_key" QDRANT__SERVICE__HOST="$host" \
      QDRANT__SERVICE__HTTP_PORT="$port" QDRANT__SERVICE__GRPC_PORT="$grpc_port" \
      QDRANT__STORAGE__STORAGE_PATH="$dir/storage" QDRANT__STORAGE__SNAPSHOTS_PATH="$dir/snapshots" \
      QDRANT__TELEMETRY_DISABLED=true
    exec setsid ./qdrant </dev/null >"$dir/qdrant.log" 2>&1
  ) &
  echo $! >"$dir/qdrant.pid"
  for _ in $(seq 1 60); do
    if body=$(curl -fsS -H "api-key: $api_key" "http://127.0.0.1:$port/" 2>/dev/null); then
      echo "$body" | grep -q "\"commit\":\"$QDRANT_COMMIT\"" || { echo "unexpected qdrant build: $body" >&2; exit 1; }
      [[ -n "$(running_pid)" ]] || { echo "the recorded pid is not the qdrant process" >&2; exit 1; }
      echo "qdrant $QDRANT_VERSION ready on $host:$port (pid $(cat "$dir/qdrant.pid"))"; return
    fi
    sleep 1
  done
  echo "qdrant did not start; see $dir/qdrant.log" >&2; exit 1
}

stop() {
  local pid
  pid="$(running_pid)"
  if [[ -z "$pid" ]]; then
    [[ -f "$dir/qdrant.pid" ]] && echo "stale pid file (not a running qdrant from $dir); removed" >&2
    rm -f "$dir/qdrant.pid"
    return
  fi
  kill -TERM "$pid" 2>/dev/null || true
  for _ in $(seq 1 300); do
    # running_pid, not kill -0: an exited but unreaped process still accepts signal 0.
    [[ -n "$(running_pid)" ]] || { rm -f "$dir/qdrant.pid"; echo "qdrant stopped"; return; }
    sleep 0.1
  done
  kill -KILL "$pid" 2>/dev/null || true
  rm -f "$dir/qdrant.pid"
  echo "qdrant did not stop within 30 s; killed" >&2
}

case "$cmd" in
  install) install ;;
  start) start ;;
  stop) stop ;;
  env) echo "export SEC_TEST_QDRANT_URL=http://127.0.0.1:$port SEC_TEST_QDRANT_API_KEY=$api_key" ;;
  *) echo "usage: $0 [install|start|stop|env] [DIR]" >&2; exit 2 ;;
esac

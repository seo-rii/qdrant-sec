#!/usr/bin/env bash
# Regression tests for tools/dev/qdrant.sh and tools/dev/postgres.sh.
#
#   tools/dev/selftest.sh [qdrant] [postgres]      (default: both)
#
#   QDRANT_SOURCE_DIR  directory holding an already verified `qdrant` binary to copy (avoids a
#                      download; the script still checks its SHA-256)
#   SELFTEST_QDRANT_PORT (16333), SELFTEST_PG_PORT (55433)
#
# qdrant: `start` piped into another command returns, the pid file names the Qdrant process
# itself, Qdrant listens on 127.0.0.1 only, and `stop` really stops it.
# postgres (as root): `start` does not change the owner of anything outside the data
# directory, refuses a parent the postgres user cannot traverse, handles a path with spaces,
# and `stop` stops the cluster.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
what=("$@")
[[ ${#what[@]} -gt 0 ]] || what=(qdrant postgres)
work="$(mktemp -d)"
chmod 0755 "$work"
fail() { echo "FAIL: $*" >&2; exit 1; }
cleanup() {
  QDRANT_HTTP_PORT="${qport:-0}" "$ROOT/tools/dev/qdrant.sh" stop "$work/qdrant" >/dev/null 2>&1 || true
  PG_DEV_PORT="${pport:-0}" "$ROOT/tools/dev/postgres.sh" stop "$work/pg parent/data dir" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

listening_on_any() { # port -> true if some socket listens on 0.0.0.0 / [::]
  local hex
  hex="$(printf '%04X' "$1")"
  local files=()
  for f in /proc/net/tcp /proc/net/tcp6; do [[ -r "$f" ]] && files+=("$f"); done
  awk -v p=":$hex" 'NR > 1 && $4 == "0A" && ($2 == "00000000" p || $2 == "00000000000000000000000000000000" p) { f = 1 } END { exit !f }' \
    "${files[@]}"
}

test_qdrant() {
  qport="${SELFTEST_QDRANT_PORT:-16333}"
  local gport=$((qport + 1)) dir="$work/qdrant" pid
  mkdir -p "$dir"
  if [[ -n "${QDRANT_SOURCE_DIR:-}" && -x "$QDRANT_SOURCE_DIR/qdrant" ]]; then
    cp "$QDRANT_SOURCE_DIR/qdrant" "$dir/qdrant"
  fi
  export QDRANT_HTTP_PORT="$qport" QDRANT_GRPC_PORT="$gport" QDRANT_API_KEY="selftest-key"
  # Piped start must return (it used to hang: the background subshell kept the pipe open).
  timeout 120 bash -c '"$0" start "$1" | cat >"$2"' "$ROOT/tools/dev/qdrant.sh" "$dir" "$work/start.out" ||
    fail "qdrant start (piped) did not return"
  cat "$work/start.out"
  pid="$(cat "$dir/qdrant.pid")"
  [[ "$(readlink "/proc/$pid/exe")" == "$(cd "$dir" && pwd -P)/qdrant" ]] ||
    fail "pid file ($pid) does not name the qdrant process"
  curl -fsS -o /dev/null -H "api-key: selftest-key" "http://127.0.0.1:$qport/" || fail "qdrant not answering"
  if listening_on_any "$qport" || listening_on_any "$gport"; then
    fail "qdrant listens on all interfaces"
  fi
  "$ROOT/tools/dev/qdrant.sh" start "$dir" | grep -q "already running" || fail "second start did not detect the instance"
  timeout 60 "$ROOT/tools/dev/qdrant.sh" stop "$dir"
  [[ ! -e "/proc/$pid/exe" ]] || [[ "$(readlink "/proc/$pid/exe" 2>/dev/null)" != *qdrant ]] ||
    fail "qdrant still running after stop"
  ! curl -fsS -o /dev/null "http://127.0.0.1:$qport/" 2>/dev/null || fail "port $qport still served after stop"
  [[ ! -e "$dir/qdrant.pid" ]] || fail "pid file left behind"
  echo "qdrant.sh: ok"
}

test_postgres() {
  pport="${SELFTEST_PG_PORT:-55433}"
  export PG_DEV_PORT="$pport"
  if [[ "$(id -u)" != 0 ]]; then
    echo "postgres.sh: ownership checks need root; running start/stop only"
  fi
  local parent="$work/pg parent" data
  data="$parent/data dir"
  mkdir -p "$parent"
  chmod 0755 "$parent"
  echo secret >"$parent/unrelated.key"
  chmod 0600 "$parent/unrelated.key"
  local owner_before
  owner_before="$(stat -c %U:%G "$parent") $(stat -c %U:%G "$parent/unrelated.key")"
  timeout 120 "$ROOT/tools/dev/postgres.sh" start "$data" | cat
  [[ "$(stat -c %U:%G "$parent") $(stat -c %U:%G "$parent/unrelated.key")" == "$owner_before" ]] ||
    fail "postgres.sh changed the owner of the data directory's parent or its files"
  if [[ "$(id -u)" == 0 ]]; then
    [[ "$(stat -c %U "$data")" == postgres ]] || fail "data directory not owned by postgres"
  fi
  local bindir="${PG_BINDIR:-$(ls -d /usr/lib/postgresql/18/bin 2>/dev/null || dirname "$(command -v pg_ctl)")}"
  "$bindir/pg_isready" -q -h 127.0.0.1 -p "$pport" || fail "cluster not accepting connections"
  "$ROOT/tools/dev/postgres.sh" stop "$data"
  ! "$bindir/pg_isready" -q -h 127.0.0.1 -p "$pport" || fail "cluster still running after stop"
  if [[ "$(id -u)" == 0 ]]; then
    local closed="$work/closed"
    mkdir -m 0700 "$closed"
    if "$ROOT/tools/dev/postgres.sh" start "$closed/data" 2>"$work/err"; then
      fail "start under a parent postgres cannot traverse succeeded"
    fi
    grep -q "cannot traverse" "$work/err" || fail "unexpected error: $(cat "$work/err")"
    [[ "$(stat -c %U "$closed")" == root ]] || fail "postgres.sh took over an untraversable parent"
  fi
  echo "postgres.sh: ok"
}

for w in "${what[@]}"; do
  case "$w" in
    qdrant) test_qdrant ;;
    postgres) test_postgres ;;
    *) echo "unknown test: $w" >&2; exit 2 ;;
  esac
done

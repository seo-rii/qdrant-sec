#!/usr/bin/env bash
# Run a throwaway PostgreSQL 18 cluster for the v2 state-store tests.
# Needs the PostgreSQL 18 server binaries (PGDG apt: postgresql-18).
# Usage: tools/dev/postgres.sh [start|stop|env] [DIR]
set -euo pipefail

cmd="${1:-start}"
dir="${2:-${PG_DEV_DIR:-$PWD/.dev/pgdata}}"
port="${PG_DEV_PORT:-55432}"
bindir="${PG_BINDIR:-$(ls -d /usr/lib/postgresql/18/bin 2>/dev/null || dirname "$(command -v pg_ctl)")}"

run() {
  if [[ "$(id -u)" == 0 ]]; then
    chown -R postgres:postgres "$(dirname "$dir")"
    su postgres -c "$*"
  else
    bash -c "$*"
  fi
}

start() {
  "$bindir/postgres" --version | grep -q ' 18\.' || { echo "PostgreSQL 18 required" >&2; exit 1; }
  mkdir -p "$(dirname "$dir")"
  if [[ ! -f "$dir/PG_VERSION" ]]; then
    run "$bindir/initdb -D '$dir' -U postgres --auth=trust -E UTF8 >/dev/null"
  fi
  if ! run "$bindir/pg_ctl -D '$dir' status >/dev/null 2>&1"; then
    run "$bindir/pg_ctl -D '$dir' -o '-p $port -c listen_addresses=127.0.0.1' -l '$dir/server.log' -w start >/dev/null"
  fi
  echo "postgres 18 ready on :$port"
}

stop() { run "$bindir/pg_ctl -D '$dir' -w stop >/dev/null" || true; }

case "$cmd" in
  start) start ;;
  stop) stop ;;
  env) echo "export SEC_TEST_DATABASE_URL=postgres://postgres@127.0.0.1:$port/postgres" ;;
  *) echo "usage: $0 [start|stop|env] [DIR]" >&2; exit 2 ;;
esac

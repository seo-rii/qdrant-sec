#!/usr/bin/env bash
# Run a throwaway PostgreSQL 18 cluster for the v2 state-store tests.
# Needs the PostgreSQL 18 server binaries (PGDG apt: postgresql-18).
# Usage: tools/dev/postgres.sh [start|stop|env] [DIR]
#
#   PG_DEV_PORT (55432), PG_BINDIR (PostgreSQL 18 bin directory)
#
# The cluster listens on 127.0.0.1 only, with trust authentication (development only).
# Run as root, the server runs as the `postgres` user: only DIR itself is created and handed to
# `postgres` (never its parent, never recursively), and every ancestor of DIR must already be
# traversable by `postgres`. Commands get their arguments as separate words (no `su -c` string).
set -euo pipefail

cmd="${1:-start}"
dir="${2:-${PG_DEV_DIR:-$PWD/.dev/pgdata}}"
port="${PG_DEV_PORT:-55432}"
bindir="${PG_BINDIR:-$(ls -d /usr/lib/postgresql/18/bin 2>/dev/null || dirname "$(command -v pg_ctl)")}"

[[ "$port" =~ ^[0-9]+$ ]] || { echo "invalid PG_DEV_PORT: $port" >&2; exit 2; }
case "$dir" in /*) ;; *) dir="$PWD/$dir" ;; esac

as_pg() {
  if [[ "$(id -u)" == 0 ]]; then
    runuser -u postgres -- "$@"
  else
    "$@"
  fi
}

prepare_dir() {
  if [[ "$(id -u)" != 0 ]]; then
    mkdir -p "$dir"
    return
  fi
  local parent
  parent="$(dirname "$dir")"
  if ! runuser -u postgres -- test -x "$parent"; then
    echo "the postgres user cannot traverse $parent (an ancestor is not searchable by it);" >&2
    echo "choose a data directory under a path postgres can reach, e.g. /var/lib/postgresql/..." >&2
    exit 1
  fi
  if [[ ! -e "$dir" ]]; then
    mkdir -m 0700 "$dir"
    chown postgres:postgres "$dir"
  elif [[ "$(stat -c %U "$dir")" != postgres ]]; then
    if [[ -n "$(ls -A "$dir")" ]]; then
      echo "$dir exists, is not owned by postgres and is not empty; refusing to take it over" >&2
      exit 1
    fi
    chown postgres:postgres "$dir"
    chmod 0700 "$dir"
  fi
}

start() {
  "$bindir/postgres" --version | grep -q ' 18\.' || { echo "PostgreSQL 18 required" >&2; exit 1; }
  prepare_dir
  if [[ ! -f "$dir/PG_VERSION" ]]; then
    as_pg "$bindir/initdb" -D "$dir" -U postgres --auth=trust -E UTF8 >/dev/null
  fi
  if ! as_pg "$bindir/pg_ctl" -D "$dir" status >/dev/null 2>&1; then
    as_pg "$bindir/pg_ctl" -D "$dir" -o "-p $port -c listen_addresses=127.0.0.1" \
      -l "$dir/server.log" -w start >/dev/null
  fi
  echo "postgres 18 ready on 127.0.0.1:$port"
}

stop() {
  [[ -f "$dir/PG_VERSION" ]] || return 0
  as_pg "$bindir/pg_ctl" -D "$dir" -w stop >/dev/null || true
}

case "$cmd" in
  start) start ;;
  stop) stop ;;
  env) echo "export SEC_TEST_DATABASE_URL=postgres://postgres@127.0.0.1:$port/postgres" ;;
  *) echo "usage: $0 [start|stop|env] [DIR]" >&2; exit 2 ;;
esac

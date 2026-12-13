#!/usr/bin/env bash
# Create the secrets of the local compose example (deploy/compose/compose.yaml) once.
# Run as root (or with sudo): the files must be owned by the container users that read them
# (qdrant-sec: uid 10001, postgres image: uid 999). Existing secrets are kept.
#
#   secrets/service/{authority.key,db-password,qdrant-api-key}   0600, uid 10001
#   secrets/postgres/db-password                                  0600, uid 999
#   secrets/qdrant-sec.toml                                       0644 (no secrets: token hash)
#   .env                                                          0600, QDRANT_API_KEY for compose
#
# The bearer token is printed once and not stored.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
umask 077

[[ "$(id -u)" == 0 ]] || { echo "run as root: secret files are chowned to the container users" >&2; exit 1; }

rand_hex() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; }
mkdir -p secrets/service secrets/postgres

[[ -s secrets/service/authority.key ]] || rand_hex >secrets/service/authority.key
[[ -s secrets/service/db-password ]] || rand_hex >secrets/service/db-password
cp secrets/service/db-password secrets/postgres/db-password
if [[ ! -s .env ]]; then
  printf 'QDRANT_API_KEY=%s\n' "$(rand_hex)" >.env
fi
sed -n 's/^QDRANT_API_KEY=//p' .env | tr -d '\n' >secrets/service/qdrant-api-key

token=""
if [[ ! -s secrets/qdrant-sec.toml ]]; then
  token="qsec-$(rand_hex)"
  token_sha256="$(printf '%s' "$token" | sha256sum | cut -d' ' -f1)"
  sed "s/@TOKEN_SHA256@/${token_sha256}/" qdrant-sec.toml >secrets/qdrant-sec.toml
  chmod 0644 secrets/qdrant-sec.toml
fi

chown 10001:10001 secrets/service secrets/service/*
chmod 0700 secrets/service
chmod 0600 secrets/service/*
chown 999:999 secrets/postgres/db-password
chmod 0600 secrets/postgres/db-password
chmod 0755 secrets secrets/postgres

if [[ -n "$token" ]]; then
  echo "bearer token for tenant-a (shown once): $token"
fi
echo "secrets ready under $(pwd)/secrets"

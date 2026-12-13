#!/usr/bin/env bash
# Builds OpenFHE v1.6.1 at the pinned commit and then the qdrant-sec CKKS worker.
#
#   tools/build-openfhe-worker.sh [--openfhe-prefix DIR] [--skip-openfhe] [--jobs N]
#
# Environment / defaults:
#   OPENFHE_PREFIX  install prefix for OpenFHE        (default: target/openfhe/prefix)
#   OPENFHE_SRC     OpenFHE source checkout            (default: target/openfhe/src)
#   WORKER_BUILD    worker build directory             (default: target/openfhe-worker)
#
#   LOCK_STRICT=1   fail when the built library/worker digests differ from the reference
#                   build recorded in deploy/lock.toml (default: warn; digests depend on the
#                   compiler version)
#
# Every pinned input (repository, tag, commit, CMake options, reference digests) comes from
# deploy/lock.toml (spec §12.1). Output: ${WORKER_BUILD}/openfhe-ckks-worker, its SHA-256 (pin
# it in the service config `ckks.worker_sha256`) and ${WORKER_BUILD}/build-record.json with the
# digests of the libraries and the worker actually built.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
lock() { python3 -I "${ROOT}/tools/lock.py" get "$1"; }
OPENFHE_REPO="$(lock openfhe.repo)"
OPENFHE_TAG="$(lock openfhe.tag)"
OPENFHE_COMMIT="$(lock openfhe.commit)"
mapfile -t OPENFHE_CMAKE_FLAGS < <(lock openfhe.cmake_flags)
OPENFHE_PREFIX="${OPENFHE_PREFIX:-${ROOT}/target/openfhe/prefix}"
OPENFHE_SRC="${OPENFHE_SRC:-${ROOT}/target/openfhe/src}"
WORKER_BUILD="${WORKER_BUILD:-${ROOT}/target/openfhe-worker}"
JOBS="$(nproc 2>/dev/null || echo 2)"
SKIP_OPENFHE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --openfhe-prefix) OPENFHE_PREFIX="$2"; shift 2 ;;
    --skip-openfhe) SKIP_OPENFHE=1; shift ;;
    --jobs) JOBS="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 64 ;;
  esac
done

if [[ "${SKIP_OPENFHE}" -eq 0 && ! -f "${OPENFHE_PREFIX}/lib/OpenFHE/OpenFHEConfig.cmake" ]]; then
  if [[ ! -d "${OPENFHE_SRC}/.git" ]]; then
    git clone --branch "${OPENFHE_TAG}" --depth 1 "${OPENFHE_REPO}" "${OPENFHE_SRC}"
  fi
  actual="$(git -C "${OPENFHE_SRC}" rev-parse HEAD)"
  if [[ "${actual}" != "${OPENFHE_COMMIT}" ]]; then
    echo "OpenFHE checkout is ${actual}, expected ${OPENFHE_COMMIT}" >&2
    exit 1
  fi
  # Options from deploy/lock.toml: single-threaded library, no tests/examples/benchmarks.
  cmake -S "${OPENFHE_SRC}" -B "${OPENFHE_SRC}/build" \
    -DCMAKE_INSTALL_PREFIX="${OPENFHE_PREFIX}" "${OPENFHE_CMAKE_FLAGS[@]}"
  cmake --build "${OPENFHE_SRC}/build" -j "${JOBS}"
  cmake --install "${OPENFHE_SRC}/build"
fi

cmake -S "${ROOT}/workers/openfhe-ckks" -B "${WORKER_BUILD}" \
  -DCMAKE_BUILD_TYPE=Release \
  -DOpenFHE_DIR="${OPENFHE_PREFIX}/lib/OpenFHE"
cmake --build "${WORKER_BUILD}" -j "${JOBS}"
(cd "${WORKER_BUILD}" && ctest --output-on-failure)

echo "worker: ${WORKER_BUILD}/openfhe-ckks-worker"
hex="$(sha256sum "${WORKER_BUILD}/openfhe-ckks-worker" | cut -d' ' -f1)"
echo "sha256 (hex): ${hex}"
python3 -I -c 'import base64, sys; print("sha256 (base64url, Digest32 pin):", base64.urlsafe_b64encode(bytes.fromhex(sys.argv[1])).decode().rstrip("="))' "${hex}"

record="${WORKER_BUILD}/build-record.json"
set +e
python3 -I "${ROOT}/tools/lock.py" build-record "${OPENFHE_PREFIX}" \
  "${WORKER_BUILD}/openfhe-ckks-worker" "${record}"
status=$?
set -e
echo "build record: ${record}"
if [[ "${status}" -eq 3 ]]; then
  echo "digests differ from the reference build in deploy/lock.toml (different toolchain?)" >&2
  if [[ "${LOCK_STRICT:-0}" == "1" ]]; then exit 1; fi
elif [[ "${status}" -ne 0 ]]; then
  exit "${status}"
fi

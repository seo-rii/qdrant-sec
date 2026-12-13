#!/usr/bin/env bash
# Builds OpenFHE v1.6.1 at the pinned commit and then the qdrant-sec CKKS worker.
#
#   tools/build-openfhe-worker.sh [--openfhe-prefix DIR] [--skip-openfhe] [--jobs N]
#                                 [--allow-unstamped-prefix]
#
# Environment / defaults:
#   OPENFHE_PREFIX  install prefix for OpenFHE        (default: target/openfhe/prefix)
#   OPENFHE_SRC     OpenFHE source checkout            (default: target/openfhe/src)
#   WORKER_BUILD    worker build directory             (default: target/openfhe-worker)
#
#   LOCK_STRICT=1   fail when the built library/worker digests differ from the reference
#                   build recorded in deploy/lock.toml (default: warn; digests depend on the
#                   compiler version, not on the build directories)
#
# Every pinned input (repository, tag, commit, CMake options, reference digests) comes from
# deploy/lock.toml (spec §12.1). OpenFHE is built as a static library and linked into the
# worker, so the worker digest covers all of the CKKS code it runs and the binary has no RUNPATH.
# Build paths are remapped (-ffile-prefix-map) in OpenFHE and in the worker, so the same
# toolchain produces the same worker digest in any directory.
#
# A prefix is reused only if its stamp file (.qdrant-sec-openfhe.stamp, written after a
# successful install by this script) records the locked commit, CMake options and compiler. A
# prefix without a matching stamp is refused; --allow-unstamped-prefix builds anyway (dev only)
# and marks the build record "openfhe_provenance": "unverified".
#
# Output: ${WORKER_BUILD}/openfhe-ckks-worker, its SHA-256 (pin it in the service config
# `ckks.worker_sha256`) and ${WORKER_BUILD}/build-record.json with the digests of the libraries
# and the worker actually built.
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
ALLOW_UNSTAMPED=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --openfhe-prefix) OPENFHE_PREFIX="$2"; shift 2 ;;
    --skip-openfhe) SKIP_OPENFHE=1; shift ;;
    --allow-unstamped-prefix) ALLOW_UNSTAMPED=1; shift ;;
    --jobs) JOBS="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 64 ;;
  esac
done

CXX_BIN="${CXX:-c++}"
STAMP="${OPENFHE_PREFIX}/.qdrant-sec-openfhe.stamp"
# The stamp is independent of the directories used: commit, locked CMake options, compiler.
expected_stamp() {
  printf 'commit=%s\n' "${OPENFHE_COMMIT}"
  printf 'tag=%s\n' "${OPENFHE_TAG}"
  printf 'cmake_flags=%s\n' "${OPENFHE_CMAKE_FLAGS[*]}"
  printf 'compiler=%s\n' "$("${CXX_BIN}" --version | head -n 1)"
}

provenance="verified"
if [[ -f "${OPENFHE_PREFIX}/lib/OpenFHE/OpenFHEConfig.cmake" ]]; then
  if [[ -f "${STAMP}" ]] && diff -q <(expected_stamp) "${STAMP}" >/dev/null; then
    echo "reusing OpenFHE prefix ${OPENFHE_PREFIX} (stamp matches the lock)"
  elif [[ "${ALLOW_UNSTAMPED}" -eq 1 ]]; then
    echo "WARNING: ${OPENFHE_PREFIX} has no stamp matching deploy/lock.toml; provenance unverified" >&2
    provenance="unverified"
  else
    echo "OpenFHE prefix ${OPENFHE_PREFIX} was not built by this script with the locked commit," >&2
    echo "CMake options and compiler (missing or different ${STAMP##*/})." >&2
    if [[ -f "${STAMP}" ]]; then diff <(expected_stamp) "${STAMP}" >&2 || true; fi
    echo "Use an empty prefix (it is rebuilt) or pass --allow-unstamped-prefix (dev only)." >&2
    exit 1
  fi
elif [[ "${SKIP_OPENFHE}" -eq 1 ]]; then
  echo "--skip-openfhe: no OpenFHE installation under ${OPENFHE_PREFIX}" >&2
  exit 1
else
  if [[ ! -d "${OPENFHE_SRC}/.git" ]]; then
    git clone --branch "${OPENFHE_TAG}" --depth 1 "${OPENFHE_REPO}" "${OPENFHE_SRC}"
  fi
  actual="$(git -C "${OPENFHE_SRC}" rev-parse HEAD)"
  if [[ "${actual}" != "${OPENFHE_COMMIT}" ]]; then
    echo "OpenFHE checkout is ${actual}, expected ${OPENFHE_COMMIT}" >&2
    exit 1
  fi
  if [[ -n "$(git -C "${OPENFHE_SRC}" status --porcelain --untracked-files=no)" ]]; then
    echo "OpenFHE checkout ${OPENFHE_SRC} has local modifications" >&2
    exit 1
  fi
  src_abs="$(cd "${OPENFHE_SRC}" && pwd -P)"
  map="-ffile-prefix-map=${src_abs}=/usr/src/openfhe"
  # Options from deploy/lock.toml: static single-threaded library, no tests/examples/benchmarks.
  # Only the path remapping is added here; it does not change the generated code.
  cmake -S "${OPENFHE_SRC}" -B "${OPENFHE_SRC}/build" \
    -DCMAKE_INSTALL_PREFIX="${OPENFHE_PREFIX}" "${OPENFHE_CMAKE_FLAGS[@]}" \
    -DCMAKE_C_FLAGS="${map}" -DCMAKE_CXX_FLAGS="${map}"
  cmake --build "${OPENFHE_SRC}/build" -j "${JOBS}"
  cmake --install "${OPENFHE_SRC}/build"
  expected_stamp > "${STAMP}"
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
  "${WORKER_BUILD}/openfhe-ckks-worker" "${record}" "${provenance}"
status=$?
set -e
echo "build record: ${record}"
if [[ "${status}" -eq 3 ]]; then
  echo "digests differ from the reference build in deploy/lock.toml (different toolchain?)" >&2
  if [[ "${LOCK_STRICT:-0}" == "1" ]]; then exit 1; fi
elif [[ "${status}" -ne 0 ]]; then
  exit "${status}"
fi

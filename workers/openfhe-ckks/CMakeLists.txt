cmake_minimum_required(VERSION 3.16)
project(qdrant_sec_openfhe_ckks_worker VERSION 1.0.0 LANGUAGES CXX)

# Pinned OpenFHE release (spec §12.1). The configure step fails on any other version.
set(QSEC_OPENFHE_VERSION "1.6.1")
set(QSEC_OPENFHE_COMMIT "b59e1f291965f14fbee5172cd83a20f5b856204f")

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

# Locate OpenFHE with -DOpenFHE_DIR=<prefix>/lib/OpenFHE or -DCMAKE_PREFIX_PATH=<prefix>.
find_package(OpenFHE CONFIG REQUIRED)
if(NOT BASE_OPENFHE_VERSION STREQUAL QSEC_OPENFHE_VERSION)
  message(FATAL_ERROR "OpenFHE ${QSEC_OPENFHE_VERSION} required, found ${BASE_OPENFHE_VERSION}")
endif()
# The version string does not identify the source: tools/build-openfhe-worker.sh writes the
# commit (and options) it built into a stamp file in the prefix. A stamp naming another commit
# is a configure error; a prefix without a stamp is only accepted with a warning.
get_filename_component(QSEC_OPENFHE_PREFIX "${OpenFHE_INCLUDE}/../.." ABSOLUTE)
set(QSEC_OPENFHE_STAMP "${QSEC_OPENFHE_PREFIX}/.qdrant-sec-openfhe.stamp")
if(EXISTS "${QSEC_OPENFHE_STAMP}")
  file(STRINGS "${QSEC_OPENFHE_STAMP}" QSEC_STAMP_COMMIT REGEX "^commit=")
  if(NOT QSEC_STAMP_COMMIT STREQUAL "commit=${QSEC_OPENFHE_COMMIT}")
    message(FATAL_ERROR "OpenFHE at ${QSEC_OPENFHE_PREFIX} was built from '${QSEC_STAMP_COMMIT}', "
                        "expected commit=${QSEC_OPENFHE_COMMIT}")
  endif()
else()
  message(WARNING "OpenFHE at ${QSEC_OPENFHE_PREFIX} has no build stamp; its commit is unverified")
endif()
if(OpenFHE_OPENMP)
  message(WARNING "OpenFHE was built with OpenMP; the worker is designed for one thread per process")
endif()
message(STATUS "OpenFHE ${BASE_OPENFHE_VERSION} at ${OpenFHE_LIBDIR}")

set(QSEC_OPENFHE_INCLUDES
    ${OpenFHE_INCLUDE}
    ${OpenFHE_INCLUDE}/third-party/include
    ${OpenFHE_INCLUDE}/core
    ${OpenFHE_INCLUDE}/pke
    ${OpenFHE_INCLUDE}/binfhe)

# The locked build links OpenFHE statically: the worker pin (`ckks.worker_sha256`) then covers
# all CKKS code and the binary carries no RUNPATH. A shared OpenFHE is accepted for development
# only; the worker runs with an empty environment, so it needs an absolute RUNPATH and its digest
# depends on the install path.
if(OpenFHE_STATIC AND NOT OpenFHE_SHARED)
  set(QSEC_OPENFHE_LINK static)
  set(CMAKE_SKIP_RPATH ON)
else()
  set(QSEC_OPENFHE_LINK shared)
  message(WARNING "OpenFHE is shared: the worker gets an absolute RUNPATH (${OpenFHE_LIBDIR}) and "
                  "is not reproducible across install paths; deploy/lock.toml pins a static build")
  set(CMAKE_BUILD_RPATH "${OpenFHE_LIBDIR}")
  set(CMAKE_INSTALL_RPATH "${OpenFHE_LIBDIR}")
endif()

# Reproducible output: no build-directory or install-prefix path is embedded (__FILE__ in
# OpenFHE headers, debug info), so the digest depends only on sources, options and toolchain.
set(QSEC_PREFIX_MAPS
    -ffile-prefix-map=${CMAKE_CURRENT_SOURCE_DIR}=/usr/src/qdrant-sec-worker
    -ffile-prefix-map=${CMAKE_CURRENT_BINARY_DIR}=/usr/src/qdrant-sec-worker/build
    -ffile-prefix-map=${QSEC_OPENFHE_PREFIX}=/usr/local)

add_executable(openfhe-ckks-worker src/main.cpp src/engine.cpp src/confine.cpp)
target_include_directories(openfhe-ckks-worker SYSTEM PRIVATE ${QSEC_OPENFHE_INCLUDES})
target_include_directories(openfhe-ckks-worker PRIVATE src)
target_compile_definitions(openfhe-ckks-worker PRIVATE
    MATHBACKEND=4
    OPENFHE_VERSION=${BASE_OPENFHE_VERSION}
    QSEC_WORKER_VERSION="${PROJECT_VERSION}"
    QSEC_OPENFHE_COMMIT="${QSEC_OPENFHE_COMMIT}")
target_compile_options(openfhe-ckks-worker PRIVATE -Wall -Wextra -Werror -Wno-unknown-pragmas
    ${QSEC_PREFIX_MAPS})
# Exploit mitigations: the worker deserializes caller-supplied ciphertexts while holding the
# secret key (SECURITY_MODEL §4).
target_compile_options(openfhe-ckks-worker PRIVATE
    -fstack-protector-strong -fstack-clash-protection -fPIE
    $<$<NOT:$<CONFIG:Debug>>:-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2>)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
  target_compile_options(openfhe-ckks-worker PRIVATE -fcf-protection=full)
endif()
target_link_options(openfhe-ckks-worker PRIVATE -pie -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
target_link_directories(openfhe-ckks-worker PRIVATE ${OpenFHE_LIBDIR})
if(QSEC_OPENFHE_LINK STREQUAL "static")
  target_link_libraries(openfhe-ckks-worker PRIVATE ${OpenFHE_STATIC_LIBRARIES})
else()
  target_link_libraries(openfhe-ckks-worker PRIVATE ${OpenFHE_SHARED_LIBRARIES})
endif()

# Pure codec test (no OpenFHE): shared fixtures with crates/sec-ckks.
enable_testing()
add_executable(frame-fixtures-test tests/fixtures_test.cpp)
target_include_directories(frame-fixtures-test PRIVATE src)
target_compile_options(frame-fixtures-test PRIVATE -Wall -Wextra -Werror ${QSEC_PREFIX_MAPS})
add_test(NAME frame-fixtures
         COMMAND frame-fixtures-test ${CMAKE_CURRENT_SOURCE_DIR}/testdata/frame-fixtures.txt)

install(TARGETS openfhe-ckks-worker RUNTIME DESTINATION bin)

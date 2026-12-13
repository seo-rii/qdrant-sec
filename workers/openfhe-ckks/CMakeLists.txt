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

# The worker runs with an empty environment (no LD_LIBRARY_PATH), so shared OpenFHE libraries
# are found through an absolute RUNPATH. A static OpenFHE build avoids this entirely.
set(CMAKE_BUILD_RPATH "${OpenFHE_LIBDIR}")
set(CMAKE_INSTALL_RPATH "${OpenFHE_LIBDIR}")

add_executable(openfhe-ckks-worker src/main.cpp src/engine.cpp)
target_include_directories(openfhe-ckks-worker SYSTEM PRIVATE ${QSEC_OPENFHE_INCLUDES})
target_include_directories(openfhe-ckks-worker PRIVATE src)
target_compile_definitions(openfhe-ckks-worker PRIVATE
    MATHBACKEND=4
    OPENFHE_VERSION=${BASE_OPENFHE_VERSION}
    QSEC_WORKER_VERSION="${PROJECT_VERSION}"
    QSEC_OPENFHE_COMMIT="${QSEC_OPENFHE_COMMIT}")
target_compile_options(openfhe-ckks-worker PRIVATE -Wall -Wextra -Werror -Wno-unknown-pragmas)
target_link_directories(openfhe-ckks-worker PRIVATE ${OpenFHE_LIBDIR})
if(OpenFHE_STATIC AND NOT OpenFHE_SHARED)
  target_link_libraries(openfhe-ckks-worker PRIVATE ${OpenFHE_STATIC_LIBRARIES})
else()
  target_link_libraries(openfhe-ckks-worker PRIVATE ${OpenFHE_SHARED_LIBRARIES})
endif()

# Pure codec test (no OpenFHE): shared fixtures with crates/sec-ckks.
enable_testing()
add_executable(frame-fixtures-test tests/fixtures_test.cpp)
target_include_directories(frame-fixtures-test PRIVATE src)
target_compile_options(frame-fixtures-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME frame-fixtures
         COMMAND frame-fixtures-test ${CMAKE_CURRENT_SOURCE_DIR}/testdata/frame-fixtures.txt)

install(TARGETS openfhe-ckks-worker RUNTIME DESTINATION bin)

# syntax=docker/dockerfile:1
# qdrant-sec production image: the `qdrant-sec` service binary and the statically linked OpenFHE
# CKKS worker on a digest-pinned Ubuntu 24.04 base. No keys, tokens, passwords or configuration
# are baked in; they are mounted at run time (docs/OPERATIONS.md).
#
#   docker build -f deploy/docker/Dockerfile -t qdrant-sec:2.0.0-alpha.1 .
#
# Pinned inputs come from deploy/lock.toml ([container], [openfhe]); `tools/lock.py check` fails
# when the ARG defaults below drift from it. The worker is built with LOCK_STRICT=1: on this base
# (the recorded reference toolchain) its SHA-256 must equal [openfhe.reference_build].worker, so
# `ckks.worker_sha256` can be pinned to the lock value. If the base's compiler ever changes, build
# with --build-arg LOCK_STRICT=0 and pin the digest printed in /opt/qdrant-sec/build-record.json.

ARG BASE_IMAGE=ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

FROM ${BASE_IMAGE} AS build
ARG RUSTUP_VERSION=1.29.3
ARG RUSTUP_INIT_SHA256=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55
ARG RUST_TOOLCHAIN=1.97.0
ARG LOCK_STRICT=1
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git g++ make cmake python3 \
 && rm -rf /var/lib/apt/lists/*
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo PATH=/opt/cargo/bin:${PATH}
RUN curl -fsSL --proto '=https' -o /opt/rustup-init \
      "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu/rustup-init" \
 && echo "${RUSTUP_INIT_SHA256}  /opt/rustup-init" | sha256sum -c - \
 && chmod 0755 /opt/rustup-init \
 && /opt/rustup-init -y --no-modify-path --profile minimal --default-toolchain "${RUST_TOOLCHAIN}" \
 && rm /opt/rustup-init

WORKDIR /src
# OpenFHE and the worker first: this layer changes only with the lock, the build script or the
# worker sources. The OpenFHE checkout is verified against the locked commit by the script.
COPY deploy/lock.toml deploy/lock.toml
COPY tools/lock.py tools/build-openfhe-worker.sh tools/
COPY workers/openfhe-ckks workers/openfhe-ckks
RUN OPENFHE_PREFIX=/opt/openfhe OPENFHE_SRC=/src/.openfhe-src WORKER_BUILD=/out/worker \
      LOCK_STRICT="${LOCK_STRICT}" tools/build-openfhe-worker.sh \
 && rm -rf /src/.openfhe-src

COPY . .
RUN cargo build --release --locked -p sec-service --bin qdrant-sec \
 && install -D -m 0755 target/release/qdrant-sec /out/qdrant-sec

FROM ${BASE_IMAGE} AS runtime
# The service runs as an unprivileged system user; the CKKS worker is its child process and
# confines itself (Landlock + seccomp) after loading keys (docs/SECURITY_MODEL.md §7). libstdc++,
# the worker's only non-libc dependency, is part of the base image.
RUN groupadd --system --gid 10001 qdrant-sec \
 && useradd --system --uid 10001 --gid qdrant-sec --home-dir /var/lib/qdrant-sec \
      --no-create-home --shell /usr/sbin/nologin qdrant-sec \
 && install -d -o qdrant-sec -g qdrant-sec -m 0700 /var/lib/qdrant-sec /var/lib/qdrant-sec-floor \
      /var/log/qdrant-sec \
 && install -d -m 0755 /etc/qdrant-sec /opt/qdrant-sec /usr/share/doc/qdrant-sec
COPY --from=build /out/qdrant-sec /usr/local/bin/qdrant-sec
COPY --from=build /out/worker/openfhe-ckks-worker /opt/qdrant-sec/openfhe-ckks-worker
COPY --from=build /out/worker/build-record.json /opt/qdrant-sec/build-record.json
COPY deploy/qdrant-sec.example.toml /usr/share/doc/qdrant-sec/qdrant-sec.example.toml
ENV QDRANT_SEC_LOG_FORMAT=json
USER 10001:10001
WORKDIR /var/lib/qdrant-sec
EXPOSE 8080 8081
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/qdrant-sec"]
CMD ["serve", "--config", "/etc/qdrant-sec/qdrant-sec.toml"]

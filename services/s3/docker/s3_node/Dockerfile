# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The S3 module's daemon (.kiro/specs/s3-compatible-storage/ task 20): one
# `s3_gateway_node` per container, its roles and endpoints from the
# environment, addressed by compose service name, for the migration-path
# scenario (services/s3/tests/docker/).
#
# Ubuntu 24.04 because the binary is built on the host against that
# libstdc++ and COPIED in, never rebuilt here, as in
# services/sqs/docker/sqs_node/Dockerfile. It must be the build that runs
# the index on Raft (RocksDB): `s3_gateway_node --help` says so. No
# HEALTHCHECK: the scenario probes readiness itself, which also sidesteps
# Podman's OCI-format HEALTHCHECK drop.
#
# No capabilities, no privileged or host networking: CLAUDE.md's container
# rules require this to run under rootless Podman.

FROM ubuntu:24.04@sha256:534baea6a22c03a63003dbc8dbe78fe34bc0d7e595d9a9dc9834884ff530eb55

# libatomic1: a clang build links network_simulator's consumers against
# libatomic, which the base image lacks.
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libatomic1 \
    && rm -rf /var/lib/apt/lists/*

COPY services/s3/docker/s3_node/dist/ /usr/local/bin/

# Fail the image build, naming the library, rather than leave a container
# to exit 127 with nothing in its log if the host build links a shared
# library this image does not carry; and refuse a build without the index
# on Raft, which every metadata node of the scenario needs.
RUN test -x /usr/local/bin/s3_gateway_node; \
    missing="$(ldd /usr/local/bin/s3_gateway_node | sed -n '/not found/p')"; \
    if [ -n "$missing" ]; then echo "s3_gateway_node: $missing" >&2; exit 1; fi; \
    /usr/local/bin/s3_gateway_node --help | grep -q 'runs the index on Raft' \
      || { echo "s3_gateway_node: built without RocksDB (no index on Raft)" >&2; exit 1; }

# The S3 API (plain HTTP in the scenario), the internal listener (mutual
# TLS) and Raft. See `s3_gateway_node --help`.
EXPOSE 9000 9443 7000

ENTRYPOINT ["/usr/local/bin/s3_gateway_node"]

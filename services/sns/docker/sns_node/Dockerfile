# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The SNS module's daemon (.kiro/specs/sns-compatible-notifications/
# task 10): one durable `sns_node` per container, addressed by compose
# service name, for the migration-path scenario (services/sns/tests/docker/).
# The scenario's subscriber queues are a Kythira `sqs_node`, staged into the
# same image so one build serves both.
#
# Ubuntu 24.04 because the binaries are built on the host against that
# libstdc++ and COPIED in, never rebuilt here, as in
# services/sqs/docker/sqs_node/Dockerfile. No HEALTHCHECK: the scenario
# probes readiness itself, which also sidesteps Podman's OCI-format
# HEALTHCHECK drop.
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

COPY services/sns/docker/sns_node/dist/ /usr/local/bin/

# Fail the image build, naming the library, rather than leave a container
# to exit 127 with nothing in its log if the host build links a shared
# library this image does not carry.
RUN for b in sns_node sqs_node; do \
        test -x "/usr/local/bin/$b" || { echo "$b: not staged" >&2; exit 1; }; \
        missing="$(ldd "/usr/local/bin/$b" | sed -n '/not found/p')"; \
        if [ -n "$missing" ]; then echo "$b: $missing" >&2; exit 1; fi; \
    done

# Raft RPC and the SNS API. See `sns_node --help`.
EXPOSE 7000 9911

ENTRYPOINT ["/usr/local/bin/sns_node"]

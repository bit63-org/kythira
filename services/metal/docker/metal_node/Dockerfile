# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The metal module's daemon and CLI (.kiro/specs/metal-host-lifecycle/
# task 4c): one `metal_node` per container, addressed by compose service
# name, with `kythira-metal` beside it so the scenario drives the admin
# API from inside the network (services/metal/tests/docker/).
#
# Ubuntu 24.04 because the binaries are built on the host against that
# libstdc++ and COPIED in, never rebuilt here, as the SQS node's are. No
# HEALTHCHECK: the scenario probes readiness itself, which also sidesteps
# Podman's OCI-format HEALTHCHECK drop.
#
# No capabilities, no privileged or host networking: CLAUDE.md's container
# rules require this to run under rootless Podman.

FROM ubuntu:24.04@sha256:534baea6a22c03a63003dbc8dbe78fe34bc0d7e595d9a9dc9834884ff530eb55

# libatomic1: a clang build links network_simulator's consumers against
# libatomic, which the base image lacks. dnsmasq-base: the boot node's
# proxyDHCP and TFTP child (task 5b-2b), without the dnsmasq package's
# service and /etc/dnsmasq.conf.
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        dnsmasq-base \
        libatomic1 \
    && rm -rf /var/lib/apt/lists/*

COPY services/metal/docker/metal_node/dist/ /usr/local/bin/

# Fail the image build, naming the library, rather than leave a container
# to exit 127 with nothing in its log if the host build links a shared
# library this image does not carry.
RUN for b in metal_node kythira-metal; do \
        test -x "/usr/local/bin/$b" || { echo "$b: missing" >&2; exit 1; }; \
        missing="$(ldd "/usr/local/bin/$b" | sed -n '/not found/p')"; \
        if [ -n "$missing" ]; then echo "$b: $missing" >&2; exit 1; fi; \
    done

# Raft RPC, the admin API, the boot surface and the boot uplink. See
# `metal_node --help`.
EXPOSE 7000 8470 8471 8472

ENTRYPOINT ["/usr/local/bin/metal_node"]

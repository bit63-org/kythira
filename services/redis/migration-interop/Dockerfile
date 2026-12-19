# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The real-cloud migration bundle's image (README.md here): the gateway
# and the stand-alone tool, built on the workflow's Ubuntu 24.04 host and
# COPIED in (never rebuilt here, as in docker/redis_gateway_node), with
# redis-cli to seed and write to the AWS caches. Its runner instance runs
# Amazon Linux, whose glibc is older than the binaries', hence the image.
#
# Built from a context holding dist/ (the two binaries) and this
# directory's acl.txt; no capabilities, no host networking.

FROM ubuntu:24.04@sha256:534baea6a22c03a63003dbc8dbe78fe34bc0d7e595d9a9dc9834884ff530eb55

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates redis-tools \
    && rm -rf /var/lib/apt/lists/*

COPY dist/redis_gateway_node dist/kythira-redis-migrate /usr/local/bin/
COPY acl.txt /etc/kythira/acl.txt

EXPOSE 7000 6379
ENTRYPOINT ["/usr/local/bin/redis_gateway_node"]

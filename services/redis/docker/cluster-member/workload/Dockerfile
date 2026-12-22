# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The cluster-client workload of the cluster member scenario
# (.kiro/specs/redis-migration-tooling/ task 15, Requirement 15.10):
# redis-py's RedisCluster and go-redis's ClusterClient, the releases and
# base images services/redis/docker/clients/Dockerfile pins. Everything
# that needs the internet happens at build time. The image runs as root:
# it is a client, nothing in it listens.

ARG REGISTRY=docker.io/

FROM ${REGISTRY}library/golang:1.24-bookworm@sha256:1a6d4452c65dea36aac2e2d606b01b4a029ec90cc1ae53890540ce6173ea77ac AS go-build
ARG GO_REDIS_REF=v9.22.0
ARG GO_REDIS_COMMIT=c7f59a2a950eb5131cc27bfff716d6d3382e4490
# GitHub sometimes resets a clone part way through ("Recv failure:
# Connection reset by peer", Redis Module run 51078766041), which
# failed the whole image build. Each clone retries up to 5 times,
# 15-60 s apart, and gives up on a connection below 1 KB/s for 60 s
# rather than sitting on it.
RUN for attempt in 1 2 3 4 5; do \
        git -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=60 \
            clone --quiet --depth 1 --branch "${GO_REDIS_REF}" \
            https://github.com/redis/go-redis.git /opt/go-redis && break; \
        rm -rf /opt/go-redis; \
        [ "$attempt" -eq 5 ] && exit 1; \
        echo "git clone failed (attempt $attempt/5), retrying in $((attempt * 15))s" >&2; \
        sleep $((attempt * 15)); \
    done \
    && test "$(git -C /opt/go-redis rev-parse HEAD)" = "${GO_REDIS_COMMIT}"
# Built as a command of the go-redis module itself, so it needs no go.mod
# or go.sum of its own.
COPY services/redis/docker/cluster-member/workload/workload.go /opt/go-redis/cmd/kythira-workload/main.go
WORKDIR /opt/go-redis
RUN CGO_ENABLED=0 go build -o /opt/workload-go ./cmd/kythira-workload

FROM ${REGISTRY}library/node:22-bookworm-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee
ARG REDIS_PY_REF=v8.0.1
ARG REDIS_PY_COMMIT=7c0fd118c48a7a863d0a0262d858d02c001c4b73
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates git python3 python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && for attempt in 1 2 3 4 5; do \
        git -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=60 \
            clone --quiet --depth 1 --branch "${REDIS_PY_REF}" \
            https://github.com/redis/redis-py.git /opt/redis-py && break; \
        rm -rf /opt/redis-py; \
        [ "$attempt" -eq 5 ] && exit 1; \
        echo "git clone failed (attempt $attempt/5), retrying in $((attempt * 15))s" >&2; \
        sleep $((attempt * 15)); \
    done \
    && test "$(git -C /opt/redis-py rev-parse HEAD)" = "${REDIS_PY_COMMIT}" \
    && python3 -m venv /opt/redis-py-venv \
    && /opt/redis-py-venv/bin/pip install --quiet --no-cache-dir /opt/redis-py
COPY --from=go-build /opt/workload-go /opt/kythira/workload-go
COPY services/redis/docker/cluster-member/workload/workload.py \
     services/redis/docker/cluster-member/workload/run.sh \
     /opt/kythira/
RUN chmod 0755 /opt/kythira/run.sh /opt/kythira/workload.py
ENTRYPOINT ["/opt/kythira/run.sh"]

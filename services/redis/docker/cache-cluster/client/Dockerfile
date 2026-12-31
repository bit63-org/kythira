# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The CI-job side of the disk-backed build cache's end-to-end test
# (.kiro/specs/disk-backed-build-cache/ task 9, Requirement 12): the two
# real clients, unmodified, pointed at the cluster the way their own
# documentation says.
#
#   * sccache 0.20.1, the release tarball CI installs, checked against the
#     same SHA-256 sums .github/actions/oci-build-cache/action.yml pins. It
#     talks to the cluster through its WebDAV backend.
#   * vcpkg at vcpkg.json's builtin-baseline (the commit CI pins), with its
#     `http` binary source.
#
# CI's own sccache gate, scripts/oci-build-cache/start-sccache.sh, is copied
# in and used as-is, so "a build passes with every node stopped" is shown
# for the script CI actually runs, not for a test-only copy of its logic.
#
# Everything that needs the internet happens here, at image build time: the
# sccache download, the vcpkg checkout and tool bootstrap, and the zlib
# source tarball and patchelf (`--only-downloads`). VCPKG_FORCE_SYSTEM_BINARIES keeps
# vcpkg on the system cmake and ninja. So when the test runs, the only
# network the client needs is the compose network, and stopping the cache
# nodes really does leave it with nothing to talk to.
#
# The image runs as root. It is the client, not the server: nothing in it
# listens, and it writes only inside its own throwaway container.

FROM ubuntu:24.04@sha256:534baea6a22c03a63003dbc8dbe78fe34bc0d7e595d9a9dc9834884ff530eb55

ARG SCCACHE_VERSION=0.20.1
ARG SCCACHE_SHA256_X86_64=c9f6c5a3ae84d9da0956b28c357a365827bda33f3383647fc0b67484c74a5ea9
ARG SCCACHE_SHA256_AARCH64=505324daad5fcbb1a3cab5d57d26ef42baf4d10b236df7de93a008196f1f2230
ARG VCPKG_COMMIT=9a7f7340a6c5f11f24c3d59f85e07143feb84e06

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential ca-certificates cmake curl git ninja-build \
        pkg-config tar unzip zip \
    && rm -rf /var/lib/apt/lists/*

RUN arch="$(uname -m)" \
    && case "$arch" in \
         x86_64)  sum="$SCCACHE_SHA256_X86_64" ;; \
         aarch64) sum="$SCCACHE_SHA256_AARCH64" ;; \
         *) echo "no pinned sccache checksum for $arch" >&2; exit 1 ;; \
       esac \
    && asset="sccache-v${SCCACHE_VERSION}-${arch}-unknown-linux-musl" \
    && curl --retry 5 --retry-all-errors --retry-delay 15 \
         --speed-limit 1000 --speed-time 60 -fsSL -o /tmp/sccache.tar.gz \
         "https://github.com/mozilla/sccache/releases/download/v${SCCACHE_VERSION}/${asset}.tar.gz" \
    && echo "${sum}  /tmp/sccache.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/sccache.tar.gz -C /usr/local/bin --strip-components=1 "${asset}/sccache" \
    && rm /tmp/sccache.tar.gz \
    && chmod 0755 /usr/local/bin/sccache \
    && sccache --version

# A shallow fetch of one commit: the whole vcpkg history is over 1 GB.
#
# Every step here talks to GitHub, and the self-hosted runners see GitHub
# reset connections often enough ("curl: (35) Recv failure: Connection
# reset by peer") that a single try fails the job every few runs. So the
# fetch, the tool bootstrap and the source download each retry up to 5
# times, 15-60 s apart.
#
# The zlib download needs one more thing: `vcpkg install --only-downloads`
# exits 0 even when the download failed (it reports the port as
# "DOWNLOADED" either way). An image built that way has no tarball, so the
# test's first install has to fetch it from GitHub after all, and when
# that fetch is reset the test fails on the very thing this image exists
# to rule out. So success here means the tarball is in downloads/, where
# vcpkg only renames a file once its SHA-512 matches the port's.
#
# patchelf needs the same check. Every Linux port build ends by fixing up
# RPATHs with it, so download mode fetches vcpkg's pinned patchelf from
# GitHub as well. When that fetch was reset, the step still exited 0 (the
# zlib tarball was there), the image shipped without patchelf, and the
# test's first zlib build fetched it from GitHub and failed on the reset
# (main run 52925003215).
ENV VCPKG_ROOT=/opt/vcpkg \
    VCPKG_DISABLE_METRICS=1 \
    VCPKG_FORCE_SYSTEM_BINARIES=1
RUN retry() { \
        for attempt in 1 2 3 4 5; do \
            "$@" && return 0; \
            [ "$attempt" -eq 5 ] && return 1; \
            echo "'$*' failed (attempt $attempt/5), retrying in $((attempt * 15))s" >&2; \
            sleep $((attempt * 15)); \
        done; \
    } \
    && zlib_downloaded() { \
        VCPKG_BINARY_SOURCES=clear "$VCPKG_ROOT/vcpkg" install zlib --only-downloads \
        && find "$VCPKG_ROOT/downloads" -maxdepth 1 -name '*zlib*.tar.gz' | grep -q . \
        && find "$VCPKG_ROOT/downloads" -maxdepth 1 -name 'patchelf-*.tar.gz' | grep -q .; \
    } \
    && git init -q "$VCPKG_ROOT" \
    && retry git -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=60 \
         -C "$VCPKG_ROOT" fetch -q --depth 1 https://github.com/microsoft/vcpkg.git "$VCPKG_COMMIT" \
    && git -C "$VCPKG_ROOT" checkout -q FETCH_HEAD \
    && retry "$VCPKG_ROOT/bootstrap-vcpkg.sh" -disableMetrics \
    && retry zlib_downloaded \
    && rm -rf "$VCPKG_ROOT/buildtrees" "$VCPKG_ROOT/packages" "$VCPKG_ROOT/installed"

COPY scripts/oci-build-cache/start-sccache.sh /usr/local/bin/start-sccache.sh
COPY services/redis/docker/cache-cluster/client/run.sh /usr/local/bin/run.sh
COPY services/redis/docker/cache-cluster/client/project /work/project
RUN chmod 0755 /usr/local/bin/start-sccache.sh /usr/local/bin/run.sh

WORKDIR /work
ENTRYPOINT ["/usr/local/bin/run.sh"]

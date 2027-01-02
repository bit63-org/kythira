# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The release builder (.kiro/specs/image-release-pipeline/ Requirement 2,
# task 6b): every compiler, library and tool a release's images are built
# with, so that the hosted build and the bit63 build run the same bytes.
# The release workflow runs it by digest (releases/builder.ref), never by
# tag; .github/workflows/release-builder.yml builds and pushes it, and a
# pull request moves the digest.
#
# Pinned three ways, so that rebuilding this file gives the same tools:
#   - the base image by digest;
#   - apt from snapshot.ubuntu.com at SNAPSHOT, so every package,
#     linux-source-6.8.0 included, is the version of that instant;
#   - Rust by version through a checksummed rustup-init, and vcpkg at
#     the commit CI uses, installing kythira's manifest
#     (vcpkg.json, vcpkg-configuration.json, vcpkg-overlays/) into
#     /opt/kythira-deps. Those inputs' digest, with this file's, is in
#     /opt/kythira-deps/inputs.sha256; releases/builder/build.sh refuses
#     a checkout whose manifest no longer matches, so a stale builder
#     cannot quietly build a release against other libraries.
#
# Build from the repository root:
#   docker build -f releases/builder/Dockerfile -t kythira-release-builder .

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09

ARG SNAPSHOT=20261228T000000Z
ARG RUSTUP_VERSION=1.29.4
ARG RUSTUP_SHA256=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13
ARG RUST_VERSION=1.101.0
ARG VCPKG_COMMIT=9a7f7340a6c5f11f24c3d59f85e07143feb84e06

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    TZ=UTC \
    RUSTUP_HOME=/opt/rust \
    CARGO_HOME=/opt/cargo \
    PATH=/opt/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# Ubuntu's own sources, pointed at the snapshot. The snapshot service
# answers plain HTTP with a redirect to HTTPS, and the base image has no
# CA certificates, so ca-certificates itself comes first with the TLS
# peer check off. That is safe: apt checks every index against the
# archive's signing keys (the snapshot signs with them too) and every
# package against the index, whatever the transport. Everything after
# it is fetched with TLS checked as well.
# The snapshot service answers 500/503 in bursts: apt retries each
# download (with its own growing back-off) before a build fails. A retry
# fetches the same package, checked against the same signed index.
RUN echo 'Acquire::Retries "10";' > /etc/apt/apt.conf.d/80-retries \
    && sed -i -E \
        -e "s|^URIs: http://(archive\|security).ubuntu.com/ubuntu/?$|URIs: https://snapshot.ubuntu.com/ubuntu/${SNAPSHOT}/|" \
        /etc/apt/sources.list.d/ubuntu.sources \
    && grep -q "snapshot.ubuntu.com/ubuntu/${SNAPSHOT}/" /etc/apt/sources.list.d/ubuntu.sources \
    && ! grep -E "^URIs:" /etc/apt/sources.list.d/ubuntu.sources | grep -v snapshot \
    && apt-get -o Acquire::https::Verify-Peer=false update -qq \
    && apt-get -o Acquire::https::Verify-Peer=false install -y --no-install-recommends ca-certificates \
    && apt-get update -qq \
    && apt-get install -y --no-install-recommends \
        autoconf autoconf-archive automake bc binutils bison build-essential \
        cmake cpio curl file flex g++-13 g++-14 git kmod libboost-json-dev \
        libelf-dev libfiu-dev liblzma-dev libssl-dev libtool libzstd-dev \
        linux-source-6.8.0 ninja-build pkg-config python3 python3-pip \
        python3-venv systemd-boot-efi systemd-ukify tar unzip xz-utils zip zstd \
    && rm -rf /var/lib/apt/lists/* \
    && dpkg-query -W -f '${Package}=${Version}\n' | sort > /opt/packages.txt

# antikythera's release build (its release/packages.txt, run by
# releases/builder/build.sh step 6 and by the sign stage's
# release/assemble.sh): SPDK's and libvfio-user's build needs, the
# storage VM's and installer's file system tools, the musl toolchain the
# patched Cloud Hypervisor links with, and the arm64 cross compilers and
# libraries for the BlueField-2 card, json-c and cmocka among them for
# the card's arm64 libvfio-user (releases/builder/arm64-libs.sh says how
# those are pinned). Rust's toolchains come from the rustup
# installed below, not Ubuntu's rustup.
COPY releases/builder/arm64-libs.sh /opt/kythira-deps/arm64-libs.sh
RUN apt-get update -qq \
    && apt-get install -y --no-install-recommends \
        bzip2 cryptsetup-bin dosfstools e2fsprogs erofs-utils \
        g++-14-aarch64-linux-gnu gcc-aarch64-linux-gnu gdisk libaio-dev \
        libbpf-dev libcmocka-dev libjson-c-dev libnuma-dev meson mtools \
        musl-tools nasm patch python3-jinja2 python3-pyelftools \
        python3-tabulate python3-yaml uuid-dev \
    && /opt/kythira-deps/arm64-libs.sh \
        libssl-dev:arm64 libboost-test-dev:arm64 libext2fs2t64:arm64 \
        libcom-err2:arm64 libblkid1:arm64 libuuid1:arm64 \
        libjson-c-dev:arm64 libcmocka-dev:arm64 \
    && rm -rf /var/lib/apt/lists/* \
    && dpkg-query -W -f '${Package}:${Architecture}=${Version}\n' | sort > /opt/packages.txt

RUN curl -fsSLo /tmp/rustup-init \
        "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu/rustup-init" \
    && echo "${RUSTUP_SHA256}  /tmp/rustup-init" | sha256sum -c - \
    && chmod +x /tmp/rustup-init \
    && /tmp/rustup-init -y --no-modify-path --profile minimal --default-toolchain "${RUST_VERSION}" \
    && rm /tmp/rustup-init \
    && rustc --version

COPY scripts/kconfig/requirements.txt /opt/kythira-deps/kconfig-requirements.txt
RUN python3 -m venv /opt/kconfig \
    && /opt/kconfig/bin/pip install --no-cache-dir -r /opt/kythira-deps/kconfig-requirements.txt

# kythira's libraries, built with the compiler the release builds with
# (g++-13, as the khold and metal workflows build khold_node), with the
# features configs/release_defconfig needs: nightly.yml's (edhoc, ion,
# rocksdb), since release_defconfig mirrors nightly_defconfig.
COPY vcpkg.json vcpkg-configuration.json /opt/kythira-deps/manifest/
COPY vcpkg-overlays /opt/kythira-deps/manifest/vcpkg-overlays
COPY releases/builder/deps-inputs.sh /opt/kythira-deps/deps-inputs.sh
COPY releases/builder/Dockerfile /opt/kythira-deps/manifest/releases/builder/Dockerfile
RUN git clone --filter=blob:none https://github.com/microsoft/vcpkg.git /opt/vcpkg \
    && git -C /opt/vcpkg checkout -q "${VCPKG_COMMIT}" \
    && /opt/vcpkg/bootstrap-vcpkg.sh -disableMetrics \
    && cd /opt/kythira-deps/manifest \
    && CC=gcc-13 CXX=g++-13 \
       LDFLAGS="-Wl,--push-state,--no-as-needed -latomic -Wl,--pop-state" \
       VCPKG_DEFAULT_TRIPLET=x64-linux \
       /opt/vcpkg/vcpkg install --triplet x64-linux --no-print-usage \
         --x-feature=edhoc --x-feature=ion --x-feature=rocksdb \
         --x-install-root=/opt/kythira-deps/vcpkg_installed \
    && rm -rf /opt/vcpkg/buildtrees /opt/vcpkg/downloads /opt/vcpkg/packages /root/.cache/vcpkg \
    && /opt/kythira-deps/deps-inputs.sh /opt/kythira-deps/manifest > /opt/kythira-deps/inputs.sha256

LABEL org.opencontainers.image.source="https://github.com/bit63-org/kythira" \
      org.opencontainers.image.description="Kythira release image builder"
WORKDIR /src

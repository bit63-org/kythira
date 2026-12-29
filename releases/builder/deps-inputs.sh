#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Prints the SHA-256 of what the release builder's libraries are made
# from, under DIR: vcpkg.json, vcpkg-configuration.json, every file of
# vcpkg-overlays/, and releases/builder/Dockerfile itself (which names
# the vcpkg commit and features), by path and content. The builder
# records it for what it was built from, and releases/builder/build.sh
# compares it with the checkout's, so a builder.ref left behind by a
# change to any of them is refused.
#
# Usage: releases/builder/deps-inputs.sh DIR

set -euo pipefail
cd "${1:?usage: deps-inputs.sh DIR}"
{
    sha256sum vcpkg.json vcpkg-configuration.json releases/builder/Dockerfile
    find vcpkg-overlays -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum
} | sha256sum | cut -d' ' -f1

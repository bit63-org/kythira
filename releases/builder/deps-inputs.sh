#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Prints the SHA-256 of the vcpkg manifest under DIR (vcpkg.json,
# vcpkg-configuration.json and every file of vcpkg-overlays/, by path and
# content): the release builder records it for the manifest it was built
# with, and releases/builder/build.sh compares it with the checkout's.
#
# Usage: releases/builder/deps-inputs.sh DIR

set -euo pipefail
cd "${1:?usage: deps-inputs.sh DIR}"
{
    sha256sum vcpkg.json vcpkg-configuration.json
    find vcpkg-overlays -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum
} | sha256sum | cut -d' ' -f1

#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Runs antikythera's release/assemble.sh in the release builder, for the
# sign stage (releases/sign_release.py --assemble; antikythera
# host-model-profiles task 13, .kiro/specs/image-release-pipeline/ task
# 7c). The images it assembles copy the builder's shared libraries and
# tools (mkfs.fat, mke2fs, ukify), so they must be made in the builder
# the build ran in, never on the runner.
#
# Every path in the arguments after -- must lie under --mount, which is
# mounted at the same path in the builder, so assemble.sh sees the paths
# sign_release.py gave it; the antikythera checkout is mounted read-only
# at /src/antikythera, as in the build. Files it writes are handed back
# to the caller's user.
#
# Usage: releases/builder/assemble.sh --builder IMAGE --antikythera DIR
#            --mount DIR [--runtime docker|podman] -- ASSEMBLE_ARGS...

set -euo pipefail

die() {
    printf 'builder-assemble: error: %s\n' "$*" >&2
    exit 2
}

builder=""
antikythera=""
mount=""
runtime="${KYTHIRA_CONTAINER_RUNTIME:-docker}"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --builder) builder="$2"; shift 2 ;;
        --antikythera) antikythera="$2"; shift 2 ;;
        --mount) mount="$2"; shift 2 ;;
        --runtime) runtime="$2"; shift 2 ;;
        --) shift; break ;;
        -h | --help)
            awk '/^# Runs antikythera/{p=1} p&&/^#/{sub(/^# ?/,""); print; next} p{exit}' \
                "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *) die "unknown argument: $1" ;;
    esac
done
[[ -n "${builder}" ]] || die "--builder IMAGE is required"
[[ -x "${antikythera}/release/assemble.sh" ]] || die "--antikythera DIR has no release/assemble.sh"
[[ -d "${mount}" ]] || die "--mount DIR is required"
mount="$(cd "${mount}" && pwd)"
antikythera="$(cd "${antikythera}" && pwd)"

outs=()
for arg in "$@"; do
    if [[ "${arg}" == /* && "${arg}/" != "${mount}/"* ]]; then
        die "${arg} is not under --mount ${mount}"
    fi
done
# The directories assemble.sh writes, to hand back afterwards.
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
    [[ "${args[i]}" == --out ]] && outs+=("${args[i + 1]}")
done

"${runtime}" run --rm \
    -v "${mount}:${mount}" -v "${antikythera}:/src/antikythera:ro" \
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
    "${builder}" /src/antikythera/release/assemble.sh "$@"
# The builder runs as root.
if [[ ${#outs[@]} -gt 0 ]]; then
    "${runtime}" run --rm -v "${mount}:${mount}" "${builder}" \
        chown -R "$(id -u):$(id -g)" "${outs[@]}"
fi

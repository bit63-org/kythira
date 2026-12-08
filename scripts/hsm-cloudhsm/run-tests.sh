#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Runs the interoperability test on the run's instance
# (.kiro/specs/hsm-independent-layers/ task 8): copies hsm_node,
# libkythira_pkcs11.so, hsm_cloudhsm_interop_test and on-instance.sh over
# SSH with the cluster's trust anchor, and runs on-instance.sh there. Its
# output streams here; the test's exit status is this script's.
#
# Usage: run-tests.sh BUILD_DIR

source "$(dirname "$0")/common.sh"

BUILD_DIR="${1:?usage: run-tests.sh BUILD_DIR}"
ip=$(state public_ip)
ssh_opts=(-i "$STATE_DIR/ssh.key" -o StrictHostKeyChecking=accept-new
    -o UserKnownHostsFile="$STATE_DIR/known_hosts" -o ConnectTimeout=10
    -o ServerAliveInterval=30)

wait_for "SSH on $ip" 600 ssh "${ssh_opts[@]}" "ubuntu@$ip" true

stage="$STATE_DIR/stage"
mkdir -p "$stage"
built() {
    local f
    f=$(find "$BUILD_DIR" -type f -name "$1" -not -path '*/CMakeFiles/*' | head -1)
    [[ -n "$f" ]] || { log "$1 is not in $BUILD_DIR; build it first"; exit 1; }
    echo "$f"
}
cp "$(built hsm_node)" "$(built libkythira_pkcs11.so)" "$(built hsm_cloudhsm_interop_test)" \
    "$(dirname "$0")/on-instance.sh" \
    "$STATE_DIR/customerCA.crt" "$stage/"
# Every shared library the binaries load except the C runtime's own, so
# the instance (the same Ubuntu release as the runner) needs no packages
# matched to the build.
mkdir -p "$stage/lib"
for bin in "$stage/hsm_node" "$stage/libkythira_pkcs11.so" "$stage/hsm_cloudhsm_interop_test"; do
    ldd "$bin" | awk '$3 ~ /^\// {print $3}'
done | sort -u | grep -Ev '/(libc|libm|libpthread|libdl|librt|ld-linux[^/]*)\.so' |
    xargs -r cp -L -t "$stage/lib/"
cp "$stage/libkythira_pkcs11.so" "$stage/lib/"
scp "${ssh_opts[@]}" -q -r "$stage"/* "ubuntu@$ip:"

# The admin and crypto user passwords exist for this run only, on the
# instance only (the cluster is deleted at the end of the run).
ssh "${ssh_opts[@]}" "ubuntu@$ip" \
    "HSM_IP=$(state hsm_ip) KYTHIRA_CLOUDHSM_MODE=${KYTHIRA_CLOUDHSM_MODE:-FIPS} bash ./on-instance.sh"

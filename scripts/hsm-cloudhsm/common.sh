#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Shared by the CloudHSM interoperability bundle's scripts
# (.kiro/specs/hsm-independent-layers/ task 8): the run's tag, where its
# state lives, and small AWS helpers. Sourced, never run.
#
# Every resource the bundle creates carries kythira:suite=hsm-cloudhsm-interop
# and kythira:run=$RUN_ID, so teardown.sh finds them by tag even when the
# state file is lost, and a sweep with no RUN_ID finds every run's leftovers.

set -euo pipefail

SUITE_TAG="hsm-cloudhsm-interop"
RUN_ID="${KYTHIRA_CLOUDHSM_RUN_ID:-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}}"
STATE_DIR="${KYTHIRA_CLOUDHSM_STATE_DIR:-${RUNNER_TEMP:-/tmp}/hsm-cloudhsm-$RUN_ID}"
mkdir -p "$STATE_DIR"
chmod 700 "$STATE_DIR"

log() { echo "[hsm-cloudhsm $(date -u +%H:%M:%S)] $*" >&2; }

# state NAME [VALUE]: read or write one value of this run's state.
state() {
    if [[ $# -eq 2 ]]; then
        printf '%s' "$2" > "$STATE_DIR/$1"
    elif [[ -f "$STATE_DIR/$1" ]]; then
        cat "$STATE_DIR/$1"
    fi
}

ec2_tags() {
    local type="$1"
    echo "ResourceType=$type,Tags=[{Key=kythira:suite,Value=$SUITE_TAG},{Key=kythira:run,Value=$RUN_ID},{Key=Name,Value=kythira-$SUITE_TAG-$RUN_ID}]"
}

hsm_tags() {
    echo "Key=kythira:suite,Value=$SUITE_TAG Key=kythira:run,Value=$RUN_ID"
}

# wait_for DESCRIPTION TIMEOUT_S COMMAND...: run COMMAND every 15 s until it
# succeeds, or fail after TIMEOUT_S.
wait_for() {
    local what="$1" timeout="$2"
    shift 2
    local deadline=$(($(date +%s) + timeout))
    until "$@"; do
        if (($(date +%s) >= deadline)); then
            log "timed out waiting for $what"
            return 1
        fi
        sleep 15
    done
}

cluster_state() {
    aws cloudhsmv2 describe-clusters --filters "clusterIds=$1" \
        --query 'Clusters[0].State' --output text
}

hsm_state() {
    aws cloudhsmv2 describe-clusters --filters "clusterIds=$1" \
        --query 'Clusters[0].Hsms[0].State' --output text
}

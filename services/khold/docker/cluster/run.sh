#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# A co-located khold cluster under load (.kiro/specs/khold-block-service/
# task 13; Requirements 1.2, 2.2, 6.3, 14.1 and 16.1-16.3).
#
#   run.sh BIN_DIR [colocated|split]
#
# BIN_DIR holds khold_node and khold_testctl. Three khold_node containers
# (khold-1 and khold-2 data members, khold-3 the log-only witness) serve
# one volume of two stripe groups; khold_testctl, in another container,
# plays the controller (signs the layouts ak-khold would deliver) and the
# initiator. Co-located (the default) the initiator talks to the group
# leaders; split (task 14, Requirement 14.3) the members run the data role
# only, khold-4 runs the gateway role only, the layout names it as the
# volume's gateway, and the initiator talks to it alone. The scenario:
#
#   1. writes the volume's first 64 MiB and reads it back (split: also
#      through hold wire version 1, which the gateway translates);
#   2. writes and reads it again while each node in turn is SIGKILLed
#      and started again;
#   3. reads everything back once all are up.
#
# Container rules (CLAUDE.md): the runtime comes from
# KYTHIRA_CONTAINER_RUNTIME (default docker; rootless podman works the
# same), nothing has a static IP (Raft peers and certificates use the
# container names; khold_testctl resolves them to the addresses layouts
# carry), no privileged mode, host networking or added capabilities.
# Faults are kill and start only.
#
# Certificates: the CA, the controller key and the initiator's
# certificate are made here before the nodes start (the nodes need the
# controller's public key in their environment). Node certificates carry
# the node's address, which only exists once its container runs, so each
# node waits for its certificate and khold_testctl issues them from
# inside the network.

set -euo pipefail

bin=$(cd "${1:?usage: run.sh BIN_DIR [colocated|split]}" && pwd)
mode=${2:-colocated}
case "$mode" in
    colocated) nodes=(1 2 3); member_roles=gateway,data ;;
    split) nodes=(1 2 3 4); member_roles=data ;;
    *) echo "run.sh: mode must be colocated or split" >&2; exit 2 ;;
esac
runtime=${KYTHIRA_CONTAINER_RUNTIME:-docker}
image=${KHOLD_CLUSTER_IMAGE:-docker.io/library/ubuntu:24.04}
prefix=${KHOLD_CLUSTER_PREFIX:-khold}
blocks=${KHOLD_CLUSTER_BLOCKS:-16384}  # 64 MiB of 4 KiB blocks
net="${prefix}-net"
uid=10001  # an unprivileged user inside the containers
work=$(mktemp -d)
volume=7
attachment=9
initiator=100

log() { printf '%s run.sh: %s\n' "$(date -u +%H:%M:%S)" "$*"; }

cleanup() {
    local rc=$?
    if ((rc != 0)); then
        for n in "${nodes[@]}"; do
            log "---- ${prefix}-$n log (last 60 lines)"
            "$runtime" logs "${prefix}-$n" 2>&1 | tail -n 60 || true
        done
    fi
    "$runtime" rm -f "${prefix}-1" "${prefix}-2" "${prefix}-3" "${prefix}-4" "${prefix}-load" \
        >/dev/null 2>&1 || true
    "$runtime" network rm "$net" >/dev/null 2>&1 || true
    rm -rf "$work" 2>/dev/null || true
    exit "$rc"
}
trap cleanup EXIT

"$runtime" rm -f "${prefix}-1" "${prefix}-2" "${prefix}-3" "${prefix}-4" "${prefix}-load" \
    >/dev/null 2>&1 || true
"$runtime" network rm "$net" >/dev/null 2>&1 || true

# Shared with the containers, which run as another uid: world-writable
# directories, world-readable files.
mkdir -p "$work/pki" "$work/layouts/1" "$work/layouts/2" "$work/layouts/3" "$work/layouts/4"
chmod -R 0777 "$work"
"$bin/khold_testctl" pki-ca --dir "$work/pki"
"$bin/khold_testctl" pki-issue --dir "$work/pki" --name initiator --server "$initiator"
controller_key=$("$bin/khold_testctl" keygen --out "$work/pki/controller.seed" --id 1)
chmod -R a+rX "$work/pki"

"$runtime" network create "$net" >/dev/null
peers="1=${prefix}-1:7100,2=${prefix}-2:7100,3=${prefix}-3:7100"
if [[ "$mode" == split ]]; then
    peers+=",4=${prefix}-4:7100"
fi

start_node() {
    local n=$1 roles=$member_roles
    if ((n == 4)); then
        roles=gateway
    fi
    "$runtime" run -d --name "${prefix}-$n" --network "$net" --network-alias "${prefix}-$n" \
        --user "$uid:$uid" \
        -v "$bin:/opt/khold:ro,z" -v "$work:/work:z" \
        -e KYTHIRA_SERVICES=khold \
        -e KYTHIRA_KHOLD_ROLES="$roles" \
        -e KYTHIRA_NODE_ID="$n" \
        -e KYTHIRA_NODE_DATA_DIR=/tmp/khold \
        -e KYTHIRA_NODE_PEERS="$peers" \
        -e KYTHIRA_NODE_RAFT_BIND=0.0.0.0 \
        -e KYTHIRA_NODE_RAFT_PORT=7100 \
        -e KYTHIRA_NODE_TLS_CERT="/work/pki/node-$n.pem" \
        -e KYTHIRA_NODE_TLS_KEY="/work/pki/node-$n.key" \
        -e KYTHIRA_NODE_TLS_CA=/work/pki/ca.pem \
        -e KYTHIRA_KHOLD_CONTROLLER_KEYS="$controller_key" \
        -e KYTHIRA_KHOLD_LAYOUT_DIR="/work/layouts/$n" \
        -e KYTHIRA_KHOLD_BIND=0.0.0.0 \
        "$image" sh -c "until [ -s /work/pki/node-$n.key ]; do sleep 0.2; done; exec /opt/khold/khold_node" \
        >/dev/null
}

testctl() {
    "$runtime" run --rm --network "$net" --user "$uid:$uid" \
        -v "$bin:/opt/khold:ro,z" -v "$work:/work:z" \
        "$image" /opt/khold/khold_testctl "$@"
}

load_args=(--layout /work/layouts/initiator.vlay --ca /work/pki/ca.pem
           --cert /work/pki/initiator.pem --key /work/pki/initiator.key
           --attachment "$attachment" --generation 1 --blocks "$blocks"
           --io-blocks 32 --threads 4 --op-deadline-s 90)

# Every library the binaries need must be in the image: fail here, naming
# it, rather than with a container that exits 127.
missing=$("$runtime" run --rm -v "$bin:/opt/khold:ro,z" "$image" \
    sh -c 'ldd /opt/khold/khold_node /opt/khold/khold_testctl | grep "not found" || true')
if [[ -n "$missing" ]]; then
    log "missing libraries in $image: $missing"
    exit 1
fi

log "starting ${prefix}-${nodes[0]}..${nodes[-1]} under $runtime ($mode)"
for n in "${nodes[@]}"; do
    start_node "$n"
done
for n in "${nodes[@]}"; do
    testctl pki-issue --dir /work/pki --name "node-$n" --server "$n" \
        --dns "${prefix}-$n" --dns localhost --ip "${prefix}-$n" --ip 127.0.0.1
done
gateways=()
if [[ "$mode" == split ]]; then
    gateways=(--gateway "4=${prefix}-4")
fi
testctl layout --key /work/pki/controller.seed --key-id 1 --volume "$volume" \
    --capacity-blocks 262144 --width 2 --stripe-unit 1048576 --port 7460 \
    --member "1=${prefix}-1" --member "2=${prefix}-2" --member "3=${prefix}-3:witness" \
    "${gateways[@]}" --attach "$attachment=$initiator:1" --out /work/layouts

log "step 1: write and read back $blocks blocks"
testctl load "${load_args[@]}" --rounds 1

if [[ "$mode" == split ]]; then
    # Requirement 14.5: a hold wire version 1 initiator, one endpoint per
    # volume, served by the gateway translating; then version 2 reads
    # what it wrote.
    log "step 1b: a version 1 initiator through the gateway"
    testctl load "${load_args[@]}" --rounds 2 --wire 1
    testctl load "${load_args[@]}" --rounds 2 --mode read
fi

log "step 2: the same under member restarts"
"$runtime" run -d --name "${prefix}-load" --network "$net" --user "$uid:$uid" \
    -v "$bin:/opt/khold:ro,z" -v "$work:/work:z" \
    "$image" /opt/khold/khold_testctl load "${load_args[@]}" --rounds 8 >/dev/null
for n in "${nodes[@]}"; do
    sleep 6
    log "SIGKILL ${prefix}-$n"
    "$runtime" kill "${prefix}-$n" >/dev/null
    sleep 6
    log "start ${prefix}-$n"
    "$runtime" start "${prefix}-$n" >/dev/null
done
rc=$("$runtime" wait "${prefix}-load")
"$runtime" logs "${prefix}-load"
if [[ "$rc" != 0 ]]; then
    log "the load under restarts failed ($rc)"
    exit 1
fi

log "step 3: read everything back"
testctl load "${load_args[@]}" --rounds 8 --mode read
if [[ "$mode" == split ]]; then
    testctl load "${load_args[@]}" --rounds 8 --mode read --wire 1
fi
log "passed ($mode)"

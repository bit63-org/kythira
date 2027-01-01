#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# A co-located khold cluster under load (.kiro/specs/khold-block-service/
# task 13; Requirements 1.2, 2.2, 6.3, 14.1 and 16.1-16.3).
#
#   run.sh BIN_DIR [colocated|split|migrate|reattach|bench|controller|evacuate|
#                   snapshot]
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
# Migrate (task 15, Requirements 15.1 and 15.5) moves the volume between the two
# layouts under load instead: it starts co-located with khold-4 idle,
# then step 2 becomes: the controller splits the volume (khold-4 its
# gateway), kills one node per layer (the gateway, then a data member),
# and goes back to co-located, telling khold-4 it is out. The load
# follows each new layout as the helm would (it re-reads its copy on
# stale_epoch and unknown_group) and must see the split.
#
# Reattach (task 20, Requirement 15.4) switches the initiator protocol on
# re-attach, both ways: a version 1 initiator writes through khold-4 as
# the split layout's gateway; the volume is re-attached co-located with
# a new generation and a version 2 initiator reads that back and writes
# again; then split again under a third generation, version 1 reads the
# version 2 writes, and the first generation is refused (fenced).
#
# Bench (task 23, Requirement 20.6) prints measurement rows instead:
# random 4 KiB reads and writes and sequential 1 MiB reads and writes at
# queue depths 1 and 32, co-located and then split (khold-4 the gateway),
# over the loopback of one host, then the queue-depth-32 rows again with
# KHOLD_BENCH_VOLUMES volumes (4) on the same servers at once, one
# initiator each: the row sums their IOPS and MiB/s and takes the worst
# volume's p50 and p99. Rows go to stdout and, when set, to
# $KHOLD_BENCH_OUT; KHOLD_BENCH_SECONDS sets each row's window (10).
#
# Controller (task 11) hands the volume to the controller library
# instead of fixed layouts: `khold_testctl controller` runs in its own
# container on four storage servers, places the volume (three of the
# four per group), attaches the initiator once every group committed,
# and reads the nodes' reports from /work/reports. Under load one member
# is removed for good and declared lost (a command file); every group
# that held it gets the server it did not use, the load follows the new
# layouts, and everything reads back.
#
# Evacuate (task 33; metal-host-lifecycle Requirements 10.1, 10.5 and
# 10.6) runs the same controller with metal's host link on (`controller
# --metal-listen`, mutual TLS with the storage CA) and plays metal's
# registry leader with `khold_testctl metal`: every host is refreshed
# in_service, one member's host may be absent for a reboot, and under load
# metal drains it, polling until khold says it is empty; no group keeps it
# and the load reads back what it wrote. A second drain then has no server
# left to take its replicas and is refused, and a refresh in_service
# cancels it.
#
# Snapshot (task 27f, Requirements 11.1-11.3 and 11.8) runs the
# controller as above with an object store: `khold_testctl s3`, an S3
# stand-in in its own container, which the nodes upload columns to and
# the controller's host assembles manifests in and sweeps. Under load the
# controller takes three snapshots, the ops reaching the nodes as signed
# files in each node's op directory; each must read back from the store
# as one point in time of the load's writes (khold_testctl
# snapshot-check: every load thread's slice a prefix at one pass and the
# rest at the pass before, split on a request). Then a fourth of the
# quiet volume must hold the last pass everywhere, one snapshot is
# deleted, its manifest must be gone after the sweep, and the others
# must still read back whole. Then (task 28d) the quiet volume is cloned
# and the fourth snapshot restored as new volumes, attached at the same
# initiator, while a load overwrites the source: both must read back the
# last pass while they copy and once they have; a fast restore of the
# same snapshot must attach only once copied.
#
# Container rules (CLAUDE.md): the runtime comes from
# KYTHIRA_CONTAINER_RUNTIME (default docker; rootless podman works the
# same), nothing has a static IP (Raft peers and certificates use the
# container names; khold_testctl resolves them to the addresses layouts
# carry), no privileged mode, host networking or added capabilities.
# Faults are kill and start only. A restart SIGKILLs khold_node inside
# its container and starts it again there, rather than killing and
# starting the container: a container started again may get another
# address (rootless podman does), and the layouts and node certificates
# carry the address it had.
#
# Certificates: the CA, the controller key and the initiator's
# certificate are made here before the nodes start (the nodes need the
# controller's public key in their environment). Node certificates carry
# the node's address, which only exists once its container runs, so each
# node waits for its certificate and khold_testctl issues them from
# inside the network.

set -euo pipefail

bin=$(cd "${1:?usage: run.sh BIN_DIR [colocated|split|migrate|reattach|bench|controller|evacuate|snapshot]}" && pwd)
mode=${2:-colocated}
case "$mode" in
    colocated) nodes=(1 2 3); member_roles=gateway,data ;;
    split) nodes=(1 2 3 4); member_roles=data ;;
    migrate | reattach | bench) nodes=(1 2 3 4); member_roles=gateway,data ;;
    controller | evacuate | snapshot) nodes=(1 2 3 4); member_roles=gateway,data ;;
    *) echo "run.sh: mode must be colocated, split, migrate, reattach, bench, controller," \
            "evacuate or snapshot" >&2
       exit 2 ;;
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

# One name at a time, so a name that does not exist cannot keep the
# others from going: under podman the split run found the co-located
# run's nodes, and so its network, still there.
remove_all() {
    local c
    for c in "${prefix}-1" "${prefix}-2" "${prefix}-3" "${prefix}-4" "${prefix}-load" \
        "${prefix}-ctl" "${prefix}-s3"; do
        "$runtime" rm -f "$c" >/dev/null 2>&1 || true
    done
}

cleanup() {
    local rc=$?
    if ((rc != 0)); then
        for n in "${nodes[@]}"; do
            log "---- ${prefix}-$n log (last 60 lines)"
            "$runtime" logs "${prefix}-$n" 2>&1 | tail -n 60 || true
        done
    fi
    if ((rc != 0)) && [[ "$mode" == controller || "$mode" == evacuate || "$mode" == snapshot ]]; then
        log "---- ${prefix}-ctl log (last 60 lines)"
        "$runtime" logs "${prefix}-ctl" 2>&1 | tail -n 60 || true
    fi
    remove_all
    "$runtime" network rm "$net" >/dev/null 2>&1 || true
    rm -rf "$work" 2>/dev/null || true
    exit "$rc"
}
trap cleanup EXIT

remove_all
"$runtime" network rm "$net" >/dev/null 2>&1 || true

# Shared with the containers, which run as another uid: world-writable
# directories, world-readable files.
mkdir -p "$work/pki" "$work/layouts/1" "$work/layouts/2" "$work/layouts/3" "$work/layouts/4" \
    "$work/reports/1" "$work/reports/2" "$work/reports/3" "$work/reports/4" "$work/commands"
chmod -R 0777 "$work"
"$bin/khold_testctl" pki-ca --dir "$work/pki"
"$bin/khold_testctl" pki-issue --dir "$work/pki" --name initiator --server "$initiator"
controller_key=$("$bin/khold_testctl" keygen --out "$work/pki/controller.seed" --id 1)
chmod -R a+rX "$work/pki"

"$runtime" network create "$net" >/dev/null
peers="1=${prefix}-1:7100,2=${prefix}-2:7100,3=${prefix}-3:7100"
if [[ "$mode" != colocated ]]; then
    peers+=",4=${prefix}-4:7100"
fi
# In controller and evacuate modes node 4 is a storage server like the others: the
# controller decides who holds what.
gateway_only=4
if [[ "$mode" == controller || "$mode" == evacuate || "$mode" == snapshot || "$mode" == migrate || "$mode" == reattach ||
      "$mode" == bench ]]; then
    gateway_only=0
fi
# Snapshot mode: the S3 stand-in by name, anonymous (it checks no
# signature), and snapshot ops in a directory beside each node's layouts.
snapshot_env=()
# Passed through for before/after bench rows: KYTHIRA_KHOLD_APPENDS_IN_FLIGHT=1
# runs the nodes without pipelined replication (task 24).
tuning_env=()
if [[ -n "${KYTHIRA_KHOLD_APPENDS_IN_FLIGHT:-}" ]]; then
    tuning_env=(-e KYTHIRA_KHOLD_APPENDS_IN_FLIGHT="$KYTHIRA_KHOLD_APPENDS_IN_FLIGHT")
fi
if [[ "$mode" == snapshot ]]; then
    printf 'endpoint = http://%s-s3:9000\nbucket = snaps\nprefix = khold\n' "$prefix" \
        >"$work/store.conf"
    chmod 0644 "$work/store.conf"
fi

start_node() {
    local n=$1 roles=$member_roles
    if [[ "$mode" == snapshot ]]; then
        snapshot_env=(-e KYTHIRA_KHOLD_OP_DIR="/work/layouts/$n/ops"
                      -e KYTHIRA_KHOLD_SNAPSHOT_STORES=1=/work/store.conf)
    fi
    if ((n == gateway_only)); then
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
        -e KYTHIRA_KHOLD_REPORT_DIR="/work/reports/$n" \
        -e KYTHIRA_KHOLD_BIND=0.0.0.0 \
        "${snapshot_env[@]}" \
        "${tuning_env[@]}" \
        "$image" sh -c "until [ -s /work/pki/node-$n.key ]; do sleep 0.2; done
            trap 'kill -TERM \$pid 2>/dev/null; exit 0' TERM
            while :; do
                while [ -e /work/down-$n ]; do sleep 0.2; done
                /opt/khold/khold_node &
                pid=\$!
                echo \$pid >/tmp/khold_node.pid
                wait \$pid
            done" \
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
# The controller's layout at `epoch`, attaching the initiator under
# generation $gen; extra arguments name a gateway (--gateway) or a server
# that must learn it is out (--notify).
gen=1
layout() {
    local epoch=$1
    shift
    testctl layout --key /work/pki/controller.seed --key-id 1 --volume "$volume" \
        --epoch "$epoch" --capacity-blocks 262144 --width 2 --stripe-unit 1048576 --port 7460 \
        --member "1=${prefix}-1" --member "2=${prefix}-2" --member "3=${prefix}-3:witness" \
        "$@" --attach "$attachment=$initiator:$gen" --out /work/layouts
}
if [[ "$mode" == split || "$mode" == reattach ]]; then
    layout 1 --gateway "4=${prefix}-4"
elif [[ "$mode" != controller && "$mode" != evacuate && "$mode" != snapshot ]]; then
    layout 1
fi

if [[ "$mode" == snapshot ]]; then
    "$runtime" run -d --name "${prefix}-s3" --network "$net" --network-alias "${prefix}-s3" \
        --user "$uid:$uid" -v "$bin:/opt/khold:ro,z" \
        "$image" /opt/khold/khold_testctl s3 --port 9000 >/dev/null
    "$runtime" run -d --name "${prefix}-ctl" --network "$net" --user "$uid:$uid" \
        -v "$bin:/opt/khold:ro,z" -v "$work:/work:z" \
        "$image" /opt/khold/khold_testctl controller --key /work/pki/controller.seed --key-id 1 \
        --volume "$volume" --capacity-blocks 262144 --stripe-unit 1048576 \
        --server "1=${prefix}-1" --server "2=${prefix}-2" --server "3=${prefix}-3" \
        --server "4=${prefix}-4" --attach "$attachment=$initiator" --out /work/layouts \
        --reports /work/reports --commands /work/commands \
        --snapshot-store /work/store.conf >/dev/null
    status() { cat "$work/layouts/status" 2>/dev/null || true; }
    snapshot_line() { sed -n "s/^$1 //p" "$work/layouts/snapshots" 2>/dev/null || true; }
    wait_snapshot() {  # ID STATE SECONDS: prints the manifest
        local i line
        for ((i = 0; i < $3 * 5; i++)); do
            line=$(snapshot_line "$1")
            if [[ "$line" == "$2 "* ]]; then
                printf '%s\n' "${line#* }"
                return 0
            fi
            if [[ "$line" == failed* ]]; then
                break
            fi
            sleep 0.2
        done
        log "snapshot $1 did not reach $2 in $3 s (it is: ${line:-absent})" >&2
        return 1
    }
    check() {  # MANIFEST ARGS...
        local m=$1
        shift
        testctl snapshot-check --store /work/store.conf --lineage "$volume" --manifest "$m" \
            --blocks "$blocks" --threads 4 --io-blocks 32 "$@"
    }
    for ((i = 0; i < 600; i++)); do
        [[ "$(status)" =~ "attached 1" ]] && break
        sleep 0.2
    done
    [[ "$(status)" =~ "attached 1" ]] || { log "never attached: $(status)"; exit 1; }
    log "controller: $(status)"
    log "step 1: write and read back $blocks blocks"
    testctl load "${load_args[@]}" --rounds 1
    passes=8
    "$runtime" run -d --name "${prefix}-load" --network "$net" --user "$uid:$uid" \
        -v "$bin:/opt/khold:ro,z" -v "$work:/work:z" \
        "$image" /opt/khold/khold_testctl load "${load_args[@]}" --rounds "$passes" >/dev/null
    log "step 2: three snapshots under load"
    declare -A manifest
    # A pass takes several seconds; spaced like this each snapshot lands
    # in a later pass than the first, whose writes change nothing.
    for id in 1 2 3; do
        sleep $((id == 1 ? 12 : 8))
        touch "$work/commands/snapshot-$id"
        manifest[$id]=$(wait_snapshot "$id" completed 120)
        log "snapshot $id: ${manifest[$id]}"
    done
    rc=$("$runtime" wait "${prefix}-load")
    "$runtime" logs "${prefix}-load" 2>&1
    if [[ "$rc" != 0 ]]; then
        log "the load under snapshots failed ($rc)"
        exit 1
    fi
    for id in 1 2 3; do
        check "${manifest[$id]}"
    done
    log "step 3: a snapshot of the quiet volume holds the last pass"
    touch "$work/commands/snapshot-4"
    manifest[4]=$(wait_snapshot 4 completed 120)
    check "${manifest[4]}" --expect-pass "$passes"
    log "step 4: delete snapshot 2; the sweep keeps what the others need"
    touch "$work/commands/unsnapshot-2"
    wait_snapshot 2 gone 120 >/dev/null
    check "${manifest[2]}" --gone 1
    for id in 1 3 4; do
        check "${manifest[$id]}"
    done
    # Task 28d: volumes made from a snapshot and from a volume. Each is
    # attached at the same initiator as attachment 9 + its ID; its layout
    # lands at initiator-ID.vlay and its state in status-ID.
    command() {  # NAME TEXT: written aside, then renamed into place
        printf '%s\n' "$2" >"$work/commands/.$1"
        mv "$work/commands/.$1" "$work/commands/$1"
    }
    volume_status() { cat "$work/layouts/status-$1" 2>/dev/null || true; }
    wait_volume() {  # ID PATTERN SECONDS
        local i
        for ((i = 0; i < $3 * 5; i++)); do
            [[ "$(volume_status "$1")" =~ $2 ]] && return 0
            sleep 0.2
        done
        log "volume $1 never matched '$2' in $3 s (it is: $(volume_status "$1"))" >&2
        return 1
    }
    read_volume() {  # ID PASS: every block of volume ID holds pass PASS
        testctl load --layout "/work/layouts/initiator-$1.vlay" --ca /work/pki/ca.pem \
            --cert /work/pki/initiator.pem --key /work/pki/initiator.key \
            --attachment $((attachment + $1)) --generation 1 --blocks "$blocks" \
            --io-blocks 32 --threads 4 --op-deadline-s 90 --rounds "$2" --mode read
    }
    log "step 5: clone the quiet volume, restore snapshot 4, and overwrite the source"
    command clone-21 "$volume"
    command restore-22 "4"
    wait_volume 21 "attached 1" 120
    wait_volume 22 "attached 1" 120
    # The source now takes passes 1 and 2 while both new volumes are still
    # copying: neither may see them, the clone because it reads the
    # source's frozen cut, the restore because it reads the store.
    "$runtime" rm "${prefix}-load" >/dev/null
    "$runtime" run -d --name "${prefix}-load" --network "$net" --user "$uid:$uid" \
        -v "$bin:/opt/khold:ro,z" -v "$work:/work:z" \
        "$image" /opt/khold/khold_testctl load "${load_args[@]}" --rounds 2 >/dev/null
    log "clone: $(volume_status 21); restore: $(volume_status 22)"
    read_volume 21 "$passes"
    read_volume 22 "$passes"
    rc=$("$runtime" wait "${prefix}-load")
    "$runtime" logs "${prefix}-load" 2>&1
    "$runtime" rm "${prefix}-load" >/dev/null
    if [[ "$rc" != 0 ]]; then
        log "the load on the source during the copies failed ($rc)"
        exit 1
    fi
    log "step 6: both copied in full, and still the moment they were made"
    wait_volume 21 "hydrated 1" 300
    wait_volume 22 "hydrated 1" 300
    read_volume 21 "$passes"
    read_volume 22 "$passes"
    log "step 7: a fast restore attaches only once copied"
    command restore-23 "4 fast"
    wait_volume 23 "attached 1" 300
    [[ "$(volume_status 23)" =~ "hydrated 1 creating 0" ]] ||
        { log "a fast restore attached before it was copied: $(volume_status 23)"; exit 1; }
    read_volume 23 "$passes"
    touch "$work/commands/stop"
    log "passed ($mode)"
    exit 0
fi

if [[ "$mode" == controller || "$mode" == evacuate ]]; then
    # Task 11: the controller library places the volume on three of the
    # four servers per group, attaches the initiator, and when a member
    # is lost for good replaces it with the server the group does not
    # use, while the load runs.
    metal_args=()
    if [[ "$mode" == evacuate ]]; then
        # Metal's link: the controller's listener and metal's client
        # each hold a storage-CA certificate; the client checks the
        # listener's DNS name.
        testctl pki-issue --dir /work/pki --name ctl --server 200 --dns "${prefix}-ctl"
        testctl pki-issue --dir /work/pki --name metal --server 300 --dns metal
        metal_args=(--metal-listen 7470 --metal-cert /work/pki/ctl.pem
                    --metal-key /work/pki/ctl.key --metal-ca /work/pki/ca.pem)
    fi
    "$runtime" run -d --name "${prefix}-ctl" --network "$net" --user "$uid:$uid" \
        -v "$bin:/opt/khold:ro,z" -v "$work:/work:z" \
        "$image" /opt/khold/khold_testctl controller --key /work/pki/controller.seed --key-id 1 \
        --volume "$volume" --capacity-blocks 262144 --stripe-unit 1048576 \
        --server "1=${prefix}-1" --server "2=${prefix}-2" --server "3=${prefix}-3" \
        --server "4=${prefix}-4" --attach "$attachment=$initiator" --out /work/layouts \
        --reports /work/reports --commands /work/commands "${metal_args[@]}" >/dev/null
    status() { cat "$work/layouts/status" 2>/dev/null || true; }
    wait_status() {  # PATTERN SECONDS
        local i
        for ((i = 0; i < $2 * 5; i++)); do
            if [[ "$(status)" =~ $1 ]]; then
                return 0
            fi
            sleep 0.2
        done
        log "the controller did not reach '$1' in $2 s (status: $(status))"
        return 1
    }
    wait_status "attached 1" 120
    log "controller: $(status)"
    log "step 1: write and read back $blocks blocks"
    testctl load "${load_args[@]}" --rounds 1
    "$runtime" run -d --name "${prefix}-load" --network "$net" --user "$uid:$uid" \
        -v "$bin:/opt/khold:ro,z" -v "$work:/work:z" \
        "$image" /opt/khold/khold_testctl load "${load_args[@]}" --rounds 8 >/dev/null
    sleep 6
    members=$(status | sed -n 's/.* members \([0-9,]*\) .*/\1/p')
    victim=${members%%,*}
    if [[ "$mode" == evacuate ]]; then
        # Metal's registry leader, as metal_node's service agent calls it
        # (each container is its own host: host ID = server ID).
        metal() {
            testctl metal --url "https://${prefix}-ctl:7470" --ca /work/pki/ca.pem \
                --cert /work/pki/metal.pem --key /work/pki/metal.key "$@"
        }
        for n in "${nodes[@]}"; do
            metal --call join --host "$n" --state in_service --until done --seconds 60
            metal --call refresh --host "$n" --state in_service --rack "rack-$n" \
                --power-domain "pdu-$n"
        done
        metal --call absence --host "$victim" --state in_service --until done --seconds 60
        log "step 2: metal drains ${prefix}-$victim under load (members $members)"
        metal --call refresh --host "$victim" --state draining
        metal --call drain --host "$victim" --state draining --until done --seconds 600
        if [[ "$(status)" =~ members[^r]*$victim ]]; then
            log "drain done but server $victim is still a member: $(status)"
            exit 1
        fi
        log "controller: $(status)"
        rc=$("$runtime" wait "${prefix}-load")
        out=$("$runtime" logs "${prefix}-load" 2>&1)
        printf '%s\n' "$out"
        if [[ "$rc" != 0 ]]; then
            log "the load under the drain failed ($rc)"
            exit 1
        fi
        log "step 3: read everything back"
        testctl load "${load_args[@]}" --rounds 8 --mode read
        # Three servers left for three-member groups: a second drain has
        # nowhere to put its replicas (Requirement 10.5).
        members=$(status | sed -n 's/.* members \([0-9,]*\) .*/\1/p')
        second=${members%%,*}
        log "step 4: a second drain (${prefix}-$second) has no target"
        metal --call refresh --host "$second" --state draining
        rc=0
        metal --call drain --host "$second" --state draining --until done --seconds 60 || rc=$?
        if [[ "$rc" != 3 ]]; then
            log "the second drain was not refused (exit $rc)"
            exit 1
        fi
        metal --call refresh --host "$second" --state in_service
        # Still whole after the refusal and its cancel (pass 8 is the last
        # the load wrote).
        testctl load "${load_args[@]}" --rounds 8 --mode read
        touch "$work/commands/stop"
        log "passed ($mode)"
        exit 0
    fi
    log "step 2: ${prefix}-$victim lost for good under load (members $members)"
    "$runtime" rm -f "${prefix}-$victim" >/dev/null
    # The controller only reads the name and removes the file, which the
    # world-writable directory allows. Nothing may touch the file after
    # it appears: the controller can remove it at once, so a chmod here
    # failed with "No such file or directory" and set -e ended the run.
    touch "$work/commands/lost-$victim"
    # Every group that held it gets the server it did not use; the old
    # member leaves once the new one is in sync.
    for ((i = 0; i < 3000; i++)); do
        cur=$(status)
        if [[ ! "$cur" =~ members[^r]*$victim ]] && [[ "$cur" =~ "retiring 0" ]]; then
            break
        fi
        sleep 0.2
    done
    if [[ "$(status)" =~ members[^r]*$victim ]]; then
        log "server $victim is still a member: $(status)"
        exit 1
    fi
    log "controller: $(status)"
    rc=$("$runtime" wait "${prefix}-load")
    out=$("$runtime" logs "${prefix}-load" 2>&1)
    printf '%s\n' "$out"
    if [[ "$rc" != 0 ]]; then
        log "the load under the replacement failed ($rc)"
        exit 1
    fi
    log "step 3: read everything back"
    testctl load "${load_args[@]}" --rounds 8 --mode read
    touch "$work/commands/stop"
    log "passed ($mode)"
    exit 0
fi

if [[ "$mode" == bench ]]; then
    secs=${KHOLD_BENCH_SECONDS:-10}
    bench_args=(--layout /work/layouts/initiator.vlay --ca /work/pki/ca.pem
                --cert /work/pki/initiator.pem --key /work/pki/initiator.key
                --attachment "$attachment" --generation 1 --blocks "$blocks"
                --seconds "$secs")
    rows=$'| layout | pattern | io KiB | qd | IOPS | MiB/s | p50 us | p99 us |\n'
    rows+=$'|---|---|---|---|---|---|---|---|\n'
    log "bench: filling $blocks blocks"
    testctl load "${load_args[@]}" --rounds 1
    matrix() {
        local label=$1 qd
        for qd in 1 32; do
            rows+=$(testctl bench "${bench_args[@]}" --label "$label" --pattern randread \
                --qd "$qd")$'\n'
            rows+=$(testctl bench "${bench_args[@]}" --label "$label" --pattern randwrite \
                --qd "$qd")$'\n'
            rows+=$(testctl bench "${bench_args[@]}" --label "$label" --pattern seqread \
                --io-blocks 256 --qd "$qd")$'\n'
            rows+=$(testctl bench "${bench_args[@]}" --label "$label" --pattern seqwrite \
                --io-blocks 256 --qd "$qd")$'\n'
        done
    }
    log "bench: co-located"
    matrix co-located
    # Many volumes on the same servers, each with its own groups (first
    # group volume << 6) and initiator, all measured at once.
    nvol=${KHOLD_BENCH_VOLUMES:-4}
    cp "$work/layouts/initiator.vlay" "$work/layouts/initiator-$volume.vlay"
    vols=("$volume")
    for ((v = volume + 1; v < volume + nvol; v++)); do
        volume=$v layout 1 >/dev/null
        cp "$work/layouts/initiator.vlay" "$work/layouts/initiator-$v.vlay"
        vols+=("$v")
    done
    # -f: initiator.vlay belongs to the containers' user, so the runner
    # cannot open it for writing; it may still replace it in the shared
    # directory.
    cp -f "$work/layouts/initiator-$volume.vlay" "$work/layouts/initiator.vlay"
    for v in "${vols[@]:1}"; do
        log "bench: filling volume $v"
        testctl load "${load_args[@]/initiator.vlay/initiator-$v.vlay}" --rounds 1
    done
    # One row per pattern: IOPS and MiB/s summed, p50 and p99 the worst.
    many() {
        local pattern=$1 io=$2 v
        local -a pids=()
        for v in "${vols[@]}"; do
            testctl bench "${bench_args[@]/initiator.vlay/initiator-$v.vlay}" \
                --label many --pattern "$pattern" --io-blocks "$io" --qd 32 \
                >"$work/many-$v.row" &
            pids+=($!)
        done
        wait "${pids[@]}"
        cat "$work"/many-*.row | awk -F'|' -v n="${#vols[@]}" '
            { iops += $6; mib += $7; if ($8 > p50) p50 = $8; if ($9 > p99) p99 = $9
              pat = $3; kib = $4 }
            END { printf "| %d volumes |%s|%s| 32 | %d | %.1f | %d | %d |\n",
                  n, pat, kib, iops, mib, p50, p99 }'
        rm -f "$work"/many-*.row
    }
    log "bench: $nvol volumes"
    rows+=$(many randread 1)$'\n'
    rows+=$(many randwrite 1)$'\n'
    rows+=$(many seqread 256)$'\n'
    rows+=$(many seqwrite 256)$'\n'
    layout 2 --gateway "4=${prefix}-4"
    testctl load "${load_args[@]}" --rounds 1 --mode read  # sessions follow the split
    log "bench: split"
    matrix split
    printf '%s' "$rows"
    if [[ -n "${KHOLD_BENCH_OUT:-}" ]]; then
        printf '%s' "$rows" >"$KHOLD_BENCH_OUT"
    fi
    log "passed ($mode)"
    exit 0
fi

if [[ "$mode" == reattach ]]; then
    log "step 1: version 1 through the gateway, generation 1"
    testctl load "${load_args[@]}" --rounds 1 --wire 1
    log "step 2: re-attached co-located, generation 2: version 2 direct"
    gen=2
    layout 2 --notify 4
    testctl load "${load_args[@]}" --generation 2 --rounds 1 --mode read
    testctl load "${load_args[@]}" --generation 2 --rounds 2
    log "step 3: re-attached split, generation 3: version 1 again"
    gen=3
    layout 3 --gateway "4=${prefix}-4"
    testctl load "${load_args[@]}" --generation 3 --rounds 2 --mode read --wire 1
    if refused=$(testctl load "${load_args[@]}" --generation 1 --rounds 1 --mode read \
        --wire 1 --op-deadline-s 10 2>&1); then
        log "generation 1 was not fenced"
        exit 1
    fi
    log "generation 1 refused: $(printf '%s\n' "$refused" | tail -n 1)"
    log "passed ($mode)"
    exit 0
fi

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

restart() {
    log "SIGKILL khold_node in ${prefix}-$1"
    touch "$work/down-$1"
    "$runtime" exec "${prefix}-$1" sh -c 'kill -KILL "$(cat /tmp/khold_node.pid)"' >/dev/null
    sleep 6
    log "start khold_node in ${prefix}-$1"
    rm -f "$work/down-$1"
}

if [[ "$mode" == migrate ]]; then
    log "step 2: co-located -> split -> co-located under load, one node per layer killed"
else
    log "step 2: the same under member restarts"
fi
"$runtime" run -d --name "${prefix}-load" --network "$net" --user "$uid:$uid" \
    -v "$bin:/opt/khold:ro,z" -v "$work:/work:z" \
    "$image" /opt/khold/khold_testctl load "${load_args[@]}" --rounds 8 >/dev/null
if [[ "$mode" == migrate ]]; then
    sleep 6
    log "layout 2: split, ${prefix}-4 the gateway"
    layout 2 --gateway "4=${prefix}-4"
    sleep 6
    restart 4  # the gateway layer
    sleep 6
    restart 1  # the data layer
    sleep 6
    log "layout 3: co-located again, ${prefix}-4 told it is out"
    layout 3 --notify 4
else
    for n in "${nodes[@]}"; do
        sleep 6
        restart "$n"
    done
fi
rc=$("$runtime" wait "${prefix}-load")
out=$("$runtime" logs "${prefix}-load" 2>&1)
printf '%s\n' "$out"
if [[ "$rc" != 0 ]]; then
    log "the load under restarts failed ($rc)"
    exit 1
fi
if [[ "$mode" == migrate ]]; then
    # Four workers each see the split (the move back only reaches a
    # worker still writing; step 3 reads through the co-located layout).
    moves=$(printf '%s\n' "$out" | sed -n 's/.*layout moves \([0-9]*\).*/\1/p' | tail -n 1)
    if [[ "${moves:-0}" -lt 4 ]]; then
        log "the load followed ${moves:-0} layout moves, expected at least 4"
        exit 1
    fi
fi

log "step 3: read everything back"
testctl load "${load_args[@]}" --rounds 8 --mode read
if [[ "$mode" == split ]]; then
    testctl load "${load_args[@]}" --rounds 8 --mode read --wire 1
fi
log "passed ($mode)"

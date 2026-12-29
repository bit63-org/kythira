#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The DynamoDB migration scenario in containers (.kiro/specs/
# dynamodb-independent-layers/ task 8, Requirements 11.3, 11.4, 12.3,
# 12.5): the whole path from every role on ddb-1..ddb-3 to the four-way
# split and back, under a conditional-write, transaction, Streams and GSI
# workload (migration_driver.py), killing one node of each layer on the way:
#
#   1. gateway apart: clients on ddb-gw over the voters; ddb-gw SIGKILLed
#      while clients wait on ddb-3, and started again.
#   2. front end apart: ddb-fe over ddb-2 and ddb-3 behind ddb-gw; folded
#      back half way and split off again; then ddb-fe SIGKILLed while
#      ddb-gw hands its calls to ddb-2, and started again.
#   3. segments apart: ddb-2's and ddb-3's change logs moved in place to
#      volumes on ddb-seg-2 and ddb-seg-3; ddb-seg-2 SIGKILLed and started
#      again.
#   4. data apart: ddb-4, a data-only node that joins, takes ddb-1's
#      replicas by evacuation; ddb-1 is released and recreated as a front
#      end without data; ddb-3 SIGKILLed and started again.
#
# Then every step undone: ddb-1 a data node again with ddb-4's replicas
# evacuated to it, ddb-4 released and stopped; the change logs back on
# local disk; the front end and the gateway folded back; clients on ddb-1.
# The driver checks no acknowledged write was lost, every condition and
# transaction held, the stream holds each acknowledged put once in order
# per shard, and the GSI converged.
#
# Usage:
#   run_migration.sh OUT_DIR
#
# Under $KYTHIRA_CONTAINER_RUNTIME (default docker; podman works rootless;
# KYTHIRA_COMPOSE_COMMAND overrides "<runtime> compose").
# KYTHIRA_DYNAMODB_GATEWAY names the dynamodb_gateway_node binary (default
# build/dynamodb_gateway_node under the checkout); it must be built with
# the RocksDB engine. STEP_SECONDS (default 8) is how long the workload
# runs at each step before its progress is checked.

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "${here}/../../../.." && pwd)"
out="$(mkdir -p "${1:?usage: run_migration.sh OUT_DIR}" && cd "$1" && pwd)"
gateway="${KYTHIRA_DYNAMODB_GATEWAY:-${root}/build/dynamodb_gateway_node}"
if [ ! -x "${gateway}" ]; then
    echo "no dynamodb_gateway_node at ${gateway}; set KYTHIRA_DYNAMODB_GATEWAY" >&2
    exit 2
fi
step_seconds="${STEP_SECONDS:-8}"
rm -f "${out}/endpoint" "${out}/stop" "${out}"/*.log

runtime="${KYTHIRA_CONTAINER_RUNTIME:-docker}"
read -r -a compose <<< "${KYTHIRA_COMPOSE_COMMAND:-${runtime} compose}"
image_dir="${root}/services/dynamodb/docker/dynamodb_gateway_node"
mkdir -p "${image_dir}/dist"
cp "${gateway}" "${image_dir}/dist/dynamodb_gateway_node"
"${runtime}" build -t kythira-dynamodb-node:dev "${image_dir}"

export MIGRATION_OUT="${out}"
export DDB1_ROLES=gateway,front_end,data,segments DDB1_DATA_NODES=
export GW_FRONT_ENDS=ddb-2:8000,ddb-3:8000
nodes=(ddb-1 ddb-2 ddb-3 ddb-4 ddb-seg-1 ddb-seg-2 ddb-seg-3 ddb-fe ddb-gw)
cd "${here}"
trap '"${compose[@]}" logs --no-color "${nodes[@]}" > "${out}/nodes.log" 2>&1 || true;
      "${compose[@]}" down -v --remove-orphans > /dev/null 2>&1 || true' EXIT

driver() { "${compose[@]}" exec -T driver python3 /tools/migration_driver.py "$@"; }
# The driver with the endpoint its one-off calls (wait, setup, verify) use.
driver_on() {
    local node="$1"
    shift
    "${compose[@]}" exec -T -e "ENDPOINT=http://${node}:8000" driver \
        python3 /tools/migration_driver.py "$@"
}
# A node is running and listening on its gateway port (a node that
# refuses its settings exits at once, and nothing else would notice).
serving() {
    local node
    for node in "$@"; do
        if [ -z "$("${compose[@]}" ps -q --status running "${node}")" ] ||
            ! driver listening "${node}:8000" > /dev/null; then
            echo "FAIL ${node} is not serving" >&2
            "${compose[@]}" logs --no-color --tail 20 "${node}" >&2 || true
            exit 1
        fi
    done
}
up() {
    "${compose[@]}" up -d --no-deps "$@"
    serving "$@"
}
recreate() {
    "${compose[@]}" up -d --no-deps --force-recreate "$@"
    serving "$@"
}

# The clients' endpoint: the workload re-reads it before each call.
clients_on() {
    echo "clients on $1"
    echo "http://$1:8000" > "${out}/endpoint.tmp"
    mv "${out}/endpoint.tmp" "${out}/endpoint"
}

progress() { cat "${out}/progress" 2> /dev/null || echo 0; }

# The workload runs for a step, and must have acknowledged at least $2
# writes (default 1) by its end, with up to a minute's grace for a step
# that has just moved a layer.
step() {
    local before want="${2:-1}"
    before="$(progress)"
    sleep "${step_seconds}"
    for _ in $(seq 1 120); do
        if [ "$(progress)" -ge "$((before + want))" ]; then
            echo "step '$1': $(($(progress) - before)) writes acknowledged"
            return 0
        fi
        sleep 0.5
    done
    echo "FAIL step '$1': $(($(progress) - before)) writes acknowledged, wanted ${want}," \
        "in $((step_seconds + 60)) s" >&2
    exit 1
}

# A data node answers its admin calls.
answers_admin() {
    for _ in $(seq 1 120); do
        if driver admin "$1:8000" evacuate/status '{"scope":"node"}' > /dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    echo "FAIL $1 never answered an admin call" >&2
    exit 1
}

# An evacuated node is released. Its own view of the evacuation must say
# done too: a peer it last reached before a recreate, or a group whose
# leadership moved just after the job finished, holds it back for a moment.
release() {
    for _ in $(seq 1 60); do
        if driver admin "$1:8000" release > /dev/null 2>&1; then
            echo "released $1"
            return 0
        fi
        sleep 1
    done
    driver admin "$1:8000" release
}

# SIGKILL, down while the workload runs, then started again. The rest of
# the layer carries on: the workload must keep going, not merely wake up
# once the node is back.
kill_and_start() {
    local node="$1" label="$2"
    serving "${node}"
    echo "SIGKILL ${node}"
    "${compose[@]}" kill -s KILL "${node}"
    step "${label}: ${node} down" 100
    "${compose[@]}" start "${node}"
    serving "${node}"
}

"${compose[@]}" up -d --no-deps ddb-1 ddb-2 ddb-3 ddb-seg-1 ddb-seg-2 ddb-seg-3 driver
# Freeze the Podman bridge's MAC before clients come and go, or each
# container joining or leaving can cost the others their DNS for
# seconds (scripts/pin-bridge-mac.sh). No-op under Docker.
KYTHIRA_CONTAINER_RUNTIME="${runtime}" "${root}/scripts/pin-bridge-mac.sh" $("${compose[@]}" ps -q)
# The driver installs boto3 when it starts; wait for it.
for _ in $(seq 1 180); do
    if "${compose[@]}" exec -T driver python3 -c "import boto3" > /dev/null 2>&1; then
        break
    fi
    sleep 1
done
serving ddb-1 ddb-2 ddb-3 ddb-seg-1 ddb-seg-2 ddb-seg-3
driver_on ddb-2 wait --seconds 180
driver_on ddb-2 setup
clients_on ddb-2
driver workload --out /out > "${out}/workload.log" 2>&1 &
workload=$!
step "co-located"

# 1. The gateway layer.
up ddb-gw
clients_on ddb-gw
step "gateway apart"
clients_on ddb-3
kill_and_start ddb-gw "gateway apart"
clients_on ddb-gw
step "gateway restarted"

# 2. The front-end layer: the gateway over ddb-fe alone, so ddb-fe serves
#    every call; then over ddb-fe and ddb-2, so the gateway has a front
#    end while ddb-fe is down. The clients wait on a voter while the
#    gateway is recreated.
gateway_over() {
    clients_on ddb-3
    export GW_FRONT_ENDS="$1"
    recreate ddb-gw
    clients_on ddb-gw
}
up ddb-fe
gateway_over ddb-fe:8000
step "front end apart"
# Half way back, then forward again.
gateway_over ddb-2:8000,ddb-3:8000
"${compose[@]}" stop ddb-fe
step "front end folded back half way"
up ddb-fe
gateway_over ddb-fe:8000
step "front end apart again"
gateway_over ddb-fe:8000,ddb-2:8000
kill_and_start ddb-fe "front end apart"
step "front end restarted"

# 3. The segment layer: two voters' change logs onto volumes in place.
driver store-move ddb-2:8000 '{"to":"volume","segment_node":"22"}'
step "ddb-2's change log on a volume"
driver store-move ddb-3:8000 '{"to":"volume","segment_node":"23"}'
step "ddb-3's change log on a volume"
kill_and_start ddb-seg-2 "segments apart"
step "segment node restarted"

# 4. The data layer: ddb-1's replicas to ddb-4, which joins.
up ddb-4
answers_admin ddb-4
driver evacuate ddb-2:8000 \
    '{"node":"1","targets":[{"id":"4","raft":"http://ddb-4:7000","gateway":"ddb-4:8000"}]}'
step "ddb-1 evacuated to ddb-4"
release ddb-1
# Released, it starts without data: it deletes its replicas, records that
# it left its groups, and serves clients over the data nodes.
DDB1_ROLES=gateway,front_end DDB1_DATA_NODES=ddb-2:8000,ddb-3:8000,ddb-4:8000 \
    DDB1_PEERS= DDB1_VOTERS= DDB1_ENGINE=memory recreate ddb-1
step "four ways"
clients_on ddb-1
step "clients on ddb-1, a front end without data"
clients_on ddb-gw
kill_and_start ddb-3 "data apart"
step "voter restarted"

# And back. ddb-1 a data node again: it joins, and ddb-4's replicas go to it.
recreate ddb-1
answers_admin ddb-1
driver evacuate ddb-3:8000 '{"node":"4","targets":[{"id":"1"}]}'
release ddb-4
"${compose[@]}" stop ddb-4
step "data home"
driver store-move ddb-2:8000 '{"to":"local"}'
driver store-move ddb-3:8000 '{"to":"local"}'
step "segments home"
gateway_over ddb-2:8000,ddb-3:8000
"${compose[@]}" stop ddb-fe
step "front end folded back"
clients_on ddb-1
"${compose[@]}" stop ddb-gw
step "co-located again"
# Every node that should be up still is.
serving ddb-1 ddb-2 ddb-3 ddb-seg-1 ddb-seg-2 ddb-seg-3

touch "${out}/stop"
status=0
wait "${workload}" || status=$?
cat "${out}/workload.log"
if [ "${status}" != 0 ]; then
    echo "the workload failed" >&2
    exit 1
fi
driver_on ddb-1 verify --out /out

#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Takes doc/measurements.md's rows (.kiro/specs/sns-compatible-
# notifications/ Requirement 12.5): starts one layout of $SNS_NODE on this
# host, delivering to an in-memory $SQS_NODE, and runs sns_load.py's
# standard set of loads against it, printing one table row each.
#
# Usage: SNS_NODE=... SQS_NODE=... SUITE_PYTHON=... sns_measure.sh LAYOUT
#   single      one in-memory node with every layer
#   colocated   three durable nodes, each with every layer
#   split       the five layers apart, as the client suite runs them: a
#               gateway, a front end, a delivery node, a data node and a
#               segment node
# The durable layouts need a durable sns_node. SNS_MEASURE_SECONDS (10)
# sets each load's length; SNS_DELIVERY_IDLE_MS (200, the default) is
# passed on to every node, and named in the rows' label when set.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
keys=$here/../tests/clients/keys.txt
py=${SUITE_PYTHON:-python3}
layout=${1:?usage: sns_measure.sh single|colocated|split}
seconds=${SNS_MEASURE_SECONDS:-10}
: "${SNS_NODE:?set SNS_NODE to the sns_node binary}"
: "${SQS_NODE:?set SQS_NODE to the sqs_node binary}"

export AWS_DEFAULT_REGION=us-east-1 AWS_REGION=us-east-1 AWS_EC2_METADATA_DISABLED=true
export AWS_ACCESS_KEY_ID=AKIDEXAMPLE AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY
unset AWS_SESSION_TOKEN AWS_PROFILE

# Distinct ports for the whole run, below the ephemeral range: two bare
# bind(0) picks can return the same port (see scripts/free-port.py).
free_port() { "$py" "$here/../../../scripts/free-port.py" "$dir/ports"; }
wait_port() {
  for _ in $(seq 1 100); do
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

pids=()
dir=$(mktemp -d)
# shellcheck disable=SC2329  # the EXIT trap calls it
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf -- "$dir"
}
trap cleanup EXIT
logs() { tail -n 20 "$dir"/*.log >&2; }

sqs_port=$(free_port)
SQS_LISTEN=127.0.0.1:$sqs_port SQS_ALLOW_PLAINTEXT=1 SQS_STATIC_KEYS_FILE=$keys \
  KYTHIRA_LOG_LEVEL=warning "$SQS_NODE" >"$dir/sqs.log" 2>&1 &
pids+=($!)
wait_port "$sqs_port" || { logs; exit 1; }
sqs=http://127.0.0.1:$sqs_port
printf '%s\n' "$AWS_SECRET_ACCESS_KEY" >"$dir/sqs-secret"
common=(SNS_ALLOW_PLAINTEXT=1 SNS_STATIC_KEYS_FILE="$keys" KYTHIRA_LOG_LEVEL=warning
  SNS_DELIVERY_IDLE_MS="${SNS_DELIVERY_IDLE_MS:-200}")
delivery=(SNS_SQS_ENDPOINT="$sqs" SNS_SQS_ACCESS_KEY_ID="$AWS_ACCESS_KEY_ID"
  SNS_SQS_SECRET_KEY_FILE="$dir/sqs-secret")
cluster=(KYTHIRA_NODE_INSECURE_PLAINTEXT=1 SNS_FORWARD_SECRET=measure-forward-secret-0123456789
  KYTHIRA_NODE_RAFT_BIND=127.0.0.1)

endpoints=""
case $layout in
  single)
    port=$(free_port)
    env "${common[@]}" "${delivery[@]}" SNS_LISTEN="127.0.0.1:$port" \
      SNS_ENDPOINT="http://127.0.0.1:$port" "$SNS_NODE" >"$dir/sns.log" 2>&1 &
    pids+=($!)
    wait_port "$port" || { logs; exit 1; }
    endpoints=http://127.0.0.1:$port
    ;;
  colocated)
    api=() raft=() peers="" peer_urls="" urls=()
    for i in 1 2 3; do api[i]=$(free_port); raft[i]=$(free_port); done
    for i in 1 2 3; do
      peers+="${peers:+,}$i=127.0.0.1:${raft[i]}"
      peer_urls+="${peer_urls:+,}$i=http://127.0.0.1:${api[i]}"
      urls+=("http://127.0.0.1:${api[i]}")
    done
    for i in 1 2 3; do
      mkdir -p "$dir/n$i"
      env "${common[@]}" "${delivery[@]}" "${cluster[@]}" KYTHIRA_NODE_ID=$i \
        KYTHIRA_NODE_PEERS="$peers" KYTHIRA_NODE_RAFT_PORT="${raft[i]}" \
        KYTHIRA_NODE_DATA_DIR="$dir/n$i" SNS_PEER_ENDPOINTS="$peer_urls" \
        SNS_LISTEN="127.0.0.1:${api[i]}" SNS_ENDPOINT="${urls[0]}" \
        "$SNS_NODE" >"$dir/n$i.log" 2>&1 &
      pids+=($!)
    done
    for i in 1 2 3; do wait_port "${api[i]}" || { logs; exit 1; }; done
    endpoints=$(IFS=,; echo "${urls[*]}")
    ;;
  split)
    api=() url=()
    for i in 0 1 2 3 4; do api+=("$(free_port)"); url+=("http://127.0.0.1:${api[$i]}"); done
    raft_port=$(free_port)
    names=(gw fe dl data seg) ids=(41 31 51 1 21)
    segments="21=127.0.0.1:${api[4]}@zone-a"
    remote=(SNS_DATA_ENDPOINTS="${url[3]}" SNS_DELIVERY_ENDPOINTS="${url[2]}")
    for i in 0 1 2 3 4; do
      case ${names[$i]} in
        gw) own=(KYTHIRA_SNS_ROLES=gateway SNS_FRONT_END_ENDPOINTS="${url[1]}") ;;
        fe) own=(KYTHIRA_SNS_ROLES=front_end "${remote[@]}") ;;
        dl) own=(KYTHIRA_SNS_ROLES=delivery "${remote[@]}" "${delivery[@]}") ;;
        data) own=(KYTHIRA_SNS_ROLES=data KYTHIRA_NODE_PEERS="1=127.0.0.1:$raft_port"
                   SNS_PEER_ENDPOINTS="1=${url[3]}" SNS_SEGMENT_NODES="$segments"
                   KYTHIRA_NODE_RAFT_PORT="$raft_port") ;;
        seg) own=(KYTHIRA_SNS_ROLES=segments SNS_SEGMENT_NODES="$segments") ;;
      esac
      mkdir -p "$dir/${names[$i]}"
      env "${common[@]}" "${cluster[@]}" "${own[@]}" SNS_ENDPOINT="${url[0]}" \
        KYTHIRA_NODE_ID="${ids[$i]}" KYTHIRA_NODE_DATA_DIR="$dir/${names[$i]}" \
        SNS_LISTEN="127.0.0.1:${api[$i]}" "$SNS_NODE" >"$dir/${names[$i]}.log" 2>&1 &
      pids+=($!)
    done
    for i in 0 1 2 3 4; do wait_port "${api[$i]}" || { logs; exit 1; }; done
    endpoints=${url[0]}
    ;;
  *) echo "unknown layout: $layout" >&2; exit 2 ;;
esac

# Serving, not just listening: a topic call through every layer.
"$py" - "${endpoints%%,*}" <<'PY' || { logs; exit 1; }
import sys, time
import boto3
sns = boto3.client("sns", endpoint_url=sys.argv[1])
end = time.monotonic() + 60
while True:
    try:
        sns.list_topics()
        break
    except Exception as e:  # noqa: BLE001 - any failure means not yet
        if time.monotonic() > end:
            sys.exit(f"{sys.argv[1]} did not start serving: {e}")
        time.sleep(0.5)
PY

label=$(case $layout in single) echo "in-memory, 1 node" ;; colocated) echo "co-located, 3 nodes" ;;
  split) echo "split: 5 layers" ;; esac)
if [[ -n ${SNS_DELIVERY_IDLE_MS:-} ]]; then label+=", idle ${SNS_DELIVERY_IDLE_MS} ms"; fi
# Latency at a modest rate, then throughput as fast as 8 publishers go, at
# fan-out 1 and 4; FIFO at fan-out 1; one HTTP subscriber beside a queue.
loads=("--rate 100" "--fanout 4 --rate 100" "" "--fanout 4" "--fifo --rate 100" "--fifo"
  "--http --rate 100")
for l in "${loads[@]}"; do
  # shellcheck disable=SC2086  # each load is several options
  "$py" "$here/sns_load.py" "$endpoints" "$sqs" $l --seconds "$seconds" --label "$label" \
    --markdown | tail -n 1 || { logs; exit 1; }
done

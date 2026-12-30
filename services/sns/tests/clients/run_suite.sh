#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The SNS client suites (.kiro/specs/sns-compatible-notifications/ task 11,
# Requirement 12.2): real SNS and SQS clients run the fan-out scenario of
# README.md, SNS topics delivering to queues on a Kythira SQS node, each
# failing on any error or wrong answer.
#
# Usage: run_suite.sh [CLIENT...]
#   The script starts $SQS_NODE (one in-memory node holding the subscriber
#   queues) and $SNS_NODE, delivering to it, in the layout SNS_SUITE_LAYOUT
#   names, and stops them afterwards:
#     single  one in-memory node with every layer (the default)
#     split   the five layers apart on five durable nodes: a gateway the
#             clients talk to, a front end, a delivery node, a data node
#             and a segment node holding the data node's publish log
#   The split layout needs a durable sns_node.
#
# Clients (all by default):
#   awscli  AWS CLI v2          $AWS_CLI (default aws)
#   boto3   boto3               $SUITE_PYTHON with ../evidence/requirements.txt
#   go      aws-sdk-go-v2       $SUITE_GO (default: go run ./go)
#   js      aws-sdk-js-v3       node, after npm ci in ./js
#   java    aws-sdk-java-v2     $SUITE_JAVA (default: ./java's installDist)
#
# A client whose runtime is not configured fails the run; name the clients
# to run a subset.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
py=${SUITE_PYTHON:-python3}
clients=("$@")
[ ${#clients[@]} -gt 0 ] || clients=(awscli boto3 go js java)
: "${SNS_NODE:?set SNS_NODE to the sns_node binary}"
: "${SQS_NODE:?set SQS_NODE to the sqs_node binary}"

export AWS_DEFAULT_REGION=us-east-1 AWS_REGION=us-east-1
export AWS_ACCESS_KEY_ID=AKIDEXAMPLE AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY
export AWS_EC2_METADATA_DISABLED=true
unset AWS_SESSION_TOKEN AWS_PROFILE

# Distinct ports for the whole run, below the ephemeral range: two bare
# bind(0) picks can return the same port (see scripts/free-port.py).
free_port() { "$py" "$here/../../../../scripts/free-port.py" "$dir/ports"; }
wait_port() {
  for _ in $(seq 1 100); do
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

pids=()
dir=$(mktemp -d)
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf -- "$dir"
}
trap cleanup EXIT
logs() { tail -n 20 "$dir"/*.log >&2; }

# The subscriber SQS node, which takes the suite's one key (keys.txt) from
# the clients and from the SNS delivery layer alike.
sqs_port=$(free_port)
SQS_LISTEN=127.0.0.1:$sqs_port SQS_ALLOW_PLAINTEXT=1 SQS_STATIC_KEYS_FILE=$here/keys.txt \
  KYTHIRA_LOG_LEVEL=warning SQS_COMPAT=delete-cooldown=0,purge-cooldown=0 \
  "$SQS_NODE" >"$dir/sqs.log" 2>&1 &
pids+=($!)
wait_port "$sqs_port" || { logs; exit 1; }
sqs_endpoint=http://127.0.0.1:$sqs_port
printf '%s\n' "$AWS_SECRET_ACCESS_KEY" >"$dir/sqs-secret"

# What every SNS node shares, and what only delivery nodes read
# (Requirement 10.5).
common=(SNS_ALLOW_PLAINTEXT=1 SNS_STATIC_KEYS_FILE="$here/keys.txt" KYTHIRA_LOG_LEVEL=warning
  SNS_DELIVERY_IDLE_MS=50)
delivery=(SNS_SQS_ENDPOINT="$sqs_endpoint" SNS_SQS_ACCESS_KEY_ID="$AWS_ACCESS_KEY_ID"
  SNS_SQS_SECRET_KEY_FILE="$dir/sqs-secret")

start_single() {
  local port
  port=$(free_port)
  env "${common[@]}" "${delivery[@]}" SNS_LISTEN="127.0.0.1:$port" \
    SNS_ENDPOINT="http://127.0.0.1:$port" "$SNS_NODE" >"$dir/sns.log" 2>&1 &
  pids+=($!)
  wait_port "$port" || { logs; exit 1; }
  endpoint=http://127.0.0.1:$port
}

# One node per layer, each over plaintext with the shared forwarding
# secret, as services/sns/tests/docker/compose.yml runs them.
start_split() {
  local api=() i
  for i in 0 1 2 3 4; do api+=("$(free_port)"); done
  local raft
  raft=$(free_port)
  local url=() n
  for i in 0 1 2 3 4; do url+=("http://127.0.0.1:${api[$i]}"); done
  # gw, fe, dl, data, seg
  local names=(gw fe dl data seg) ids=(41 31 51 1 21)
  local split=(KYTHIRA_NODE_INSECURE_PLAINTEXT=1 SNS_FORWARD_SECRET=suite-forward-secret-0123456789
    KYTHIRA_NODE_RAFT_BIND=127.0.0.1 SNS_ENDPOINT="${url[0]}")
  local segments="21=127.0.0.1:${api[4]}@zone-a"
  local remote=(SNS_DATA_ENDPOINTS="${url[3]}" SNS_DELIVERY_ENDPOINTS="${url[2]}")
  for i in 0 1 2 3 4; do
    n=${names[$i]}
    local own=()
    case $n in
      gw) own=(KYTHIRA_SNS_ROLES=gateway SNS_FRONT_END_ENDPOINTS="${url[1]}") ;;
      fe) own=(KYTHIRA_SNS_ROLES=front_end "${remote[@]}") ;;
      dl) own=(KYTHIRA_SNS_ROLES=delivery "${remote[@]}" "${delivery[@]}") ;;
      data) own=(KYTHIRA_SNS_ROLES=data KYTHIRA_NODE_PEERS="1=127.0.0.1:$raft"
                 SNS_PEER_ENDPOINTS="1=${url[3]}" SNS_SEGMENT_NODES="$segments"
                 KYTHIRA_NODE_RAFT_PORT="$raft") ;;
      seg) own=(KYTHIRA_SNS_ROLES=segments SNS_SEGMENT_NODES="$segments") ;;
    esac
    mkdir -p "$dir/$n"
    env "${common[@]}" "${split[@]}" "${own[@]}" KYTHIRA_NODE_ID="${ids[$i]}" \
      KYTHIRA_NODE_DATA_DIR="$dir/$n" SNS_LISTEN="127.0.0.1:${api[$i]}" \
      "$SNS_NODE" >"$dir/$n.log" 2>&1 &
    pids+=($!)
  done
  for i in 0 1 2 3 4; do
    wait_port "${api[$i]}" || { logs; exit 1; }
  done
  endpoint=${url[0]}
}

case ${SNS_SUITE_LAYOUT:-single} in
  single) start_single ;;
  split) start_split ;;
  *) echo "unknown SNS_SUITE_LAYOUT: $SNS_SUITE_LAYOUT" >&2; exit 2 ;;
esac

# Listening is not serving: wait until a topic call goes through every
# layer (the data node has elected itself and placed its publish log).
"$py" - "$endpoint" <<'PY' || { logs; exit 1; }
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

run() {
  case $1 in
    awscli) AWS_CLI=${AWS_CLI:-aws} "$here/awscli_suite.sh" "$endpoint" "$sqs_endpoint" ;;
    boto3) "$py" "$here/boto3_suite.py" "$endpoint" "$sqs_endpoint" ;;
    go)
      if [ -n "${SUITE_GO:-}" ]; then "$SUITE_GO" "$endpoint" "$sqs_endpoint"
      else (cd "$here/go" && go run . "$endpoint" "$sqs_endpoint"); fi
      ;;
    js) node "$here/js/suite.mjs" "$endpoint" "$sqs_endpoint" ;;
    java)
      "${SUITE_JAVA:-$here/java/build/install/sns-suite-java/bin/sns-suite-java}" \
        "$endpoint" "$sqs_endpoint"
      ;;
    *) echo "unknown client: $1" >&2; return 2 ;;
  esac
}

failed=()
for c in "${clients[@]}"; do
  echo "== $c"
  start=$(date +%s)
  if run "$c"; then
    echo "-- $c passed ($(( $(date +%s) - start )) s)"
  else
    echo "-- $c FAILED" >&2
    failed+=("$c")
  fi
done
if [ ${#failed[@]} -gt 0 ]; then
  logs
  echo "failed: ${failed[*]}" >&2
  exit 1
fi
echo "all ${#clients[@]} clients passed against $endpoint (${SNS_SUITE_LAYOUT:-single})"

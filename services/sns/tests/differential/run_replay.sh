#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Replays the SNS differential (.kiro/specs/sns-compatible-notifications/
# task 12) against a fresh in-memory $SNS_NODE, delivering to an in-memory
# $SQS_NODE as the client suites run them. First a self-check, the mix
# run twice against the node, which must answer alike; then every
# recordings/aws-seed-*.json compared against it.
#
# Usage: SNS_NODE=... SQS_NODE=... SUITE_PYTHON=... run_replay.sh [SEED STEPS]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
keys=$here/../clients/keys.txt
py=${SUITE_PYTHON:-python3}
seed=${1:-7}
steps=${2:-120}
: "${SNS_NODE:?set SNS_NODE to the sns_node binary}"
: "${SQS_NODE:?set SQS_NODE to the sqs_node binary}"

export AWS_ACCESS_KEY_ID=AKIDEXAMPLE AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY
export AWS_DEFAULT_REGION=us-east-1 AWS_REGION=us-east-1 AWS_EC2_METADATA_DISABLED=true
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

dir=$(mktemp -d)
pids=()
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
printf '%s\n' "$AWS_SECRET_ACCESS_KEY" >"$dir/sqs-secret"

port=$(free_port)
SNS_LISTEN=127.0.0.1:$port SNS_ENDPOINT=http://127.0.0.1:$port SNS_ALLOW_PLAINTEXT=1 \
  SNS_STATIC_KEYS_FILE=$keys KYTHIRA_LOG_LEVEL=warning \
  SNS_SQS_ENDPOINT=http://127.0.0.1:$sqs_port SNS_SQS_ACCESS_KEY_ID=$AWS_ACCESS_KEY_ID \
  SNS_SQS_SECRET_KEY_FILE=$dir/sqs-secret "$SNS_NODE" >"$dir/sns.log" 2>&1 &
pids+=($!)
wait_port "$port" || { logs; exit 1; }
endpoint=http://127.0.0.1:$port

"$py" "$here/sns_differential.py" self-check --endpoints "$endpoint,$endpoint" \
  --seed "$seed" --steps "$steps" || { logs; exit 1; }
if compgen -G "$here/recordings/aws-seed-*.json" >/dev/null; then
  "$py" "$here/sns_differential.py" compare --endpoint "$endpoint" \
    --recording "$here/recordings" --allow "$here/recordings/allow.json" || { logs; exit 1; }
else
  echo "no recordings yet (recordings/README.md); self-check only"
fi

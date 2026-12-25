#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The real-cloud bundle's HTTP comparison without an AWS account: Kythira's
# deliveries to a local endpoint against real SNS's recorded ones
# (../evidence/deliveries/deliveries.json), header by header and member
# by member, with both sides' signatures verified
# (sns_real_cloud.py compare-offline). CI runs it on every change; the
# live comparison against a real SNS topic is run_real_cloud.sh http.
#
# Usage: SNS_NODE=... SUITE_PYTHON=... run_offline.sh [OUT]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
py=${SUITE_PYTHON:-python3}
: "${SNS_NODE:?set SNS_NODE to the sns_node binary}"
out=${1:-$(mktemp -d)}
mkdir -p "$out"
export AWS_EC2_METADATA_DISABLED=true
unset AWS_SESSION_TOKEN AWS_PROFILE

port=$("$py" -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
SNS_LISTEN=127.0.0.1:$port SNS_ENDPOINT=http://127.0.0.1:$port SNS_ALLOW_PLAINTEXT=1 \
  SNS_STATIC_KEYS_FILE=$here/../clients/keys.txt KYTHIRA_LOG_LEVEL=warning \
  SNS_DELIVERY_IDLE_MS=50 "$SNS_NODE" >"$out/sns_node.log" 2>&1 &
pid=$!
trap 'kill $pid 2>/dev/null || true' EXIT
for _ in $(seq 1 100); do
  (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break
  sleep 0.1
done
"$py" "$here/sns_real_cloud.py" compare-offline --kythira "http://127.0.0.1:$port" --out "$out"

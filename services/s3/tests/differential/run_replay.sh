#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Replays the S3 differential (.kiro/specs/s3-compatible-storage/ task 22,
# Requirement 17.5) against a Kythira S3 layout (conformance/layout.py).
# First a self-check, the mix run twice against the layout, which must
# answer alike; then every recordings/aws-seed-*.json compared against it.
#
# usage: run_replay.sh <s3_gateway_node> <co-located|split> <work dir> [SEED STEPS]
#
# Environment: SUITE_PYTHON, a Python with boto3 (default python3).

set -euo pipefail

if [[ $# -lt 3 || $# -gt 5 ]]; then
    sed -n '5,12p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
fi
binary=$(realpath "$1")
layout=$2
work=$(realpath -m "$3")
seed=${4:-7}
steps=${5:-150}
here=$(cd "$(dirname "$0")" && pwd)
py=${SUITE_PYTHON:-python3}

mkdir -p "$work"
keys="$work/keys"
cat >"$keys" <<'EOF'
AKIAMAINTESTER000001 mainsecretmainsecretmainsecretmainsecr 111111111111 main admin
EOF

rm -rf "$work/layout-diff-$layout"
out="$work/layout-diff-$layout.out"
python3 "$here/../conformance/layout.py" "$binary" "$layout" "$work/layout-diff-$layout" "$keys" \
    >"$out" 2>&1 &
layout_pid=$!
stop_layout() {
    kill -TERM "$layout_pid" 2>/dev/null || true
    wait "$layout_pid" 2>/dev/null || true
}
trap stop_layout EXIT

endpoint=
for _ in $(seq 1 600); do
    endpoint=$(sed -n 's/^endpoint //p' "$out" | head -n1)
    [[ -n "$endpoint" ]] && break
    if ! kill -0 "$layout_pid" 2>/dev/null; then
        cat "$out"
        echo "run_replay: layout $layout did not start" >&2
        exit 1
    fi
    sleep 0.1
done
[[ -n "$endpoint" ]] || { cat "$out"; echo "run_replay: no endpoint" >&2; exit 1; }

export AWS_ACCESS_KEY_ID=AKIAMAINTESTER000001
export AWS_SECRET_ACCESS_KEY=mainsecretmainsecretmainsecretmainsecr
export AWS_DEFAULT_REGION=us-east-1 AWS_REGION=us-east-1
unset AWS_SESSION_TOKEN AWS_PROFILE
export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true
export AWS_CA_BUNDLE="$work/layout-diff-$layout/api-ca.pem"

"$py" "$here/s3_differential.py" self-check --endpoints "$endpoint,$endpoint" \
    --seed "$seed" --steps "$steps"
if compgen -G "$here/recordings/aws-seed-*.json" >/dev/null; then
    "$py" "$here/s3_differential.py" compare --endpoint "$endpoint" \
        --recording "$here/recordings" --allow "$here/recordings/allow.json"
else
    echo "no recordings yet (recordings/README.md); self-check only"
fi

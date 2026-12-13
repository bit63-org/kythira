#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The S3 measurement row (.kiro/specs/s3-compatible-storage/ task 23,
# Requirement 17.6): s3_measure.py's PUT and GET load by object size on
# layout.py's co-located and four-way split layouts, one after the other,
# on this host. Prints one Markdown table; doc/layers.md keeps the last
# run's.
#
# usage: measure_layouts.sh <s3_gateway_node> <work dir> [s3_measure.py options]
#
# Environment: SUITE_PYTHON, a Python with boto3 (default python3).

set -euo pipefail

if [[ $# -lt 2 ]]; then
    sed -n '5,14p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
fi
binary=$(realpath "$1")
work=$(realpath -m "$2")
shift 2
here=$(cd "$(dirname "$0")" && pwd)
layout_py="$here/../../tests/conformance/layout.py"
py=${SUITE_PYTHON:-python3}

mkdir -p "$work"
keys="$work/keys"
echo "AKIAMAINTESTER000001 mainsecretmainsecretmainsecretmainsecr 111111111111 main admin" \
    >"$keys"
export AWS_ACCESS_KEY_ID=AKIAMAINTESTER000001
export AWS_SECRET_ACCESS_KEY=mainsecretmainsecretmainsecretmainsecr
unset AWS_SESSION_TOKEN AWS_PROFILE
export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true

layout_pid=
stop_layout() {
    if [[ -n "$layout_pid" ]]; then
        kill -TERM "$layout_pid" 2>/dev/null || true
        wait "$layout_pid" 2>/dev/null || true
        layout_pid=
    fi
}
trap stop_layout EXIT

header=--header
status=0
for layout in co-located split; do
    rm -rf "${work:?}/$layout"
    out="$work/$layout.out"
    python3 "$layout_py" "$binary" "$layout" "$work/$layout" "$keys" >"$out" 2>&1 &
    layout_pid=$!
    endpoint=
    for _ in $(seq 1 600); do
        endpoint=$(sed -n 's/^endpoint //p' "$out" | head -n1)
        [[ -n "$endpoint" ]] && break
        kill -0 "$layout_pid" 2>/dev/null || break
        sleep 0.1
    done
    [[ -n "$endpoint" ]] || { cat "$out"; echo "measure: $layout did not start" >&2; exit 1; }
    "$py" "$here/s3_measure.py" --endpoint "$endpoint" --ca "$work/$layout/api-ca.pem" \
        --label "$layout" --json "$work/$layout.json" $header "$@" || status=1
    header=
    stop_layout
done
exit "$status"

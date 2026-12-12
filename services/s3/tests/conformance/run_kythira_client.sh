#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Runs Kythira's own S3 client (aws_s3_client.hpp) against a Kythira S3
# layout: the object-persistence suite real S3 gets
# (tests/aws_s3_object_persistence_real_test.cpp), pointed at layout.py's
# gateway through KYTHIRA_AWS_S3_ENDPOINT
# (.kiro/specs/s3-compatible-storage/ task 21, Requirement 17.3).
#
# usage: run_kythira_client.sh <s3_gateway_node> <co-located|split> <work dir> <test binary>
#
# Needs the aws CLI (to make the bucket), the /etc/hosts line
# run_clients.sh names (the client addresses buckets virtual-hosted), and
# root or sudo: the AWS SDK for C++ trusts only the system store, so the
# layout's CA is installed there for the run and removed after.

set -euo pipefail

if [[ $# -ne 4 ]]; then
    sed -n '5,16p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
fi
binary=$(realpath "$1")
layout=$2
work=$(realpath -m "$3")
test_binary=$(realpath "$4")
here=$(cd "$(dirname "$0")" && pwd)
domain=s3.kythira.test
sudo=()
[[ $EUID -eq 0 ]] || sudo=(sudo)

if [[ $(getent hosts "evidence.$domain" | awk '{print $1}') != 127.0.0.1 ]]; then
    echo "run_kythira_client: evidence.$domain must resolve to 127.0.0.1" >&2
    exit 2
fi

mkdir -p "$work"
keys="$work/keys"
cat >"$keys" <<'EOF'
AKIAMAINTESTER000001 mainsecretmainsecretmainsecretmainsecr 111111111111 main admin
EOF

out="$work/layout-client-$layout.out"
rm -rf "$work/layout-client-$layout" "$out"
python3 "$here/layout.py" "$binary" "$layout" "$work/layout-client-$layout" "$keys" >"$out" 2>&1 &
layout_pid=$!
system_ca=/usr/local/share/ca-certificates/kythira-conformance-client.crt
cleanup() {
    if [[ -f $system_ca ]]; then
        "${sudo[@]}" rm -f "$system_ca"
        "${sudo[@]}" update-ca-certificates --fresh >/dev/null 2>&1 || true
    fi
    kill -TERM "$layout_pid" 2>/dev/null || true
    wait "$layout_pid" 2>/dev/null || true
}
trap cleanup EXIT

endpoint=
for _ in $(seq 1 600); do
    endpoint=$(sed -n 's/^endpoint //p' "$out" | head -n1)
    [[ -n "$endpoint" ]] && break
    if ! kill -0 "$layout_pid" 2>/dev/null; then
        cat "$out"
        echo "run_kythira_client: layout $layout did not start" >&2
        exit 1
    fi
    sleep 0.1
done
[[ -n "$endpoint" ]] || { cat "$out"; echo "run_kythira_client: no endpoint" >&2; exit 1; }
endpoint="https://$domain:${endpoint##*:}"
ca="$work/layout-client-$layout/api-ca.pem"
"${sudo[@]}" cp "$ca" "$system_ca"
"${sudo[@]}" update-ca-certificates >/dev/null

export AWS_ACCESS_KEY_ID=AKIAMAINTESTER000001
export AWS_SECRET_ACCESS_KEY=mainsecretmainsecretmainsecretmainsecr
export AWS_DEFAULT_REGION=us-east-1 AWS_REGION=us-east-1
unset AWS_SESSION_TOKEN AWS_PROFILE
export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true
export NO_PROXY="${NO_PROXY:+$NO_PROXY,}.kythira.test,kythira.test"
export no_proxy="${no_proxy:+$no_proxy,}.kythira.test,kythira.test"

AWS_CA_BUNDLE="$ca" aws --endpoint-url "$endpoint" s3 mb s3://evidence >/dev/null
rc=0
KYTHIRA_AWS_S3_ENDPOINT="$endpoint" KYTHIRA_AWS_S3_BUCKET=evidence KYTHIRA_AWS_REGION=us-east-1 \
    "$test_binary" --log_level=test_suite 2>&1 | tee "$work/kythira-client-$layout.log" || rc=$?
# The suite skips itself when it cannot reach its bucket; here that is a
# failure, not a pass.
if grep -q "skipped" "$work/kythira-client-$layout.log"; then
    echo "run_kythira_client: the suite skipped cases against Kythira S3" >&2
    rc=1
fi
AWS_CA_BUNDLE="$ca" aws --endpoint-url "$endpoint" s3 rb --force s3://evidence >/dev/null || true

if ! kill -0 "$layout_pid" 2>/dev/null; then
    cat "$out"
    echo "run_kythira_client: layout $layout died during the run" >&2
    exit 1
fi
exit $rc

#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Runs MinIO's mint (the SDK and client suites in one image) against a
# Kythira S3 layout and compares the result with the expected failures
# (.kiro/specs/s3-compatible-storage/ task 21, Requirement 17.2).
#
# usage: run_mint.sh <s3_gateway_node> <co-located|split> <work dir> [--write]
#
# The layout (layout.py) runs on this host and mint in a container, which
# reaches it through the runtime's host-gateway address: no host
# networking, so rootful Docker and rootless Podman both work (CLAUDE.md,
# "Container runtime compatibility"). mint wants the endpoint as an IP
# address, so that address is looked up first and the layout's API
# certificate is made valid for it. mint trusts the chain the server
# sends, which ends with the layout's CA.
#
# Writes <work dir>/mint-<layout>/log.json and checks it with
# check_results.py against mint-expected-failures.txt; --write rewrites
# that file's entries for the layout instead.
#
# Environment:
#   KYTHIRA_CONTAINER_RUNTIME  docker (default) or podman
#   MINT_RUN_ARGS              more arguments for the mint container
#                              (a proxy, say), split on blanks

set -euo pipefail

# The image, pinned by digest: mint is built from MinIO's master branch.
MINT_IMAGE=docker.io/minio/mint@sha256:08a05e68893c68be2a83b6f79556853ed6aa3c6c9e64c823a00853e4e55d2200

# Every suite but healthcheck (MinIO's own /minio/health endpoints) and
# s3select (S3 Select is outside the spec).
SUITES=(aws-sdk-go-v2 aws-sdk-java-v2 aws-sdk-php aws-sdk-ruby awscli mc minio-go
    minio-java minio-js minio-py s3cmd versioning)

if [[ $# -lt 3 || $# -gt 4 ]]; then
    sed -n '5,25p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
fi
binary=$(realpath "$1")
layout=$2
work=$(realpath -m "$3")
mode=${4:-}
here=$(cd "$(dirname "$0")" && pwd)
runtime=${KYTHIRA_CONTAINER_RUNTIME:-docker}
read -r -a extra <<<"${MINT_RUN_ARGS:-}"

mkdir -p "$work"
"$runtime" pull -q "$MINT_IMAGE" >/dev/null

# The host as the container sees it.
host_ip=$("$runtime" run --rm --add-host kythira-host:host-gateway --entrypoint getent \
    "$MINT_IMAGE" ahostsv4 kythira-host | awk 'NR == 1 { print $1 }')
if [[ -z "$host_ip" ]]; then
    echo "run_mint: cannot find the host-gateway address" >&2
    exit 1
fi

keys="$work/keys"
cat >"$keys" <<'EOF'
AKIAMAINTESTER000001 mainsecretmainsecretmainsecretmainsecr 111111111111 main admin
EOF

out="$work/layout-mint-$layout.out"
rm -rf "$work/layout-mint-$layout" "$out"
KYTHIRA_LAYOUT_API_HOST=0.0.0.0 KYTHIRA_LAYOUT_API_IPS="$host_ip" \
    python3 "$here/layout.py" "$binary" "$layout" "$work/layout-mint-$layout" "$keys" >"$out" 2>&1 &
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
        echo "run_mint: layout $layout did not start" >&2
        exit 1
    fi
    sleep 0.1
done
[[ -n "$endpoint" ]] || { cat "$out"; echo "run_mint: no endpoint" >&2; exit 1; }
port=${endpoint##*:}

logs="$work/mint-$layout"
rm -rf "$logs"
mkdir -p "$logs"
# mint exits non-zero when any suite fails; the expected-failures check
# decides.
"$runtime" run --rm --add-host kythira-host:host-gateway \
    -e SERVER_ENDPOINT="$host_ip:$port" -e ENABLE_HTTPS=1 -e SERVER_REGION=us-east-1 \
    -e ACCESS_KEY=AKIAMAINTESTER000001 -e SECRET_KEY=mainsecretmainsecretmainsecretmainsecr \
    -e MINT_MODE=core -v "$logs:/mint/log" "${extra[@]}" "$MINT_IMAGE" "${SUITES[@]}" \
    >"$work/mint-$layout.txt" 2>&1 || true
grep -E '^\([0-9]+/[0-9]+\)|Executed' "$work/mint-$layout.txt" || true

if ! kill -0 "$layout_pid" 2>/dev/null; then
    cat "$out"
    echo "run_mint: layout $layout died during the run" >&2
    exit 1
fi
if [[ ! -s "$logs/log.json" ]]; then
    tail -n 50 "$work/mint-$layout.txt"
    echo "run_mint: mint wrote no log.json" >&2
    exit 1
fi

if [[ "$mode" == "--write" ]]; then
    python3 "$here/check_results.py" --write "$logs/log.json" "$here/mint-expected-failures.txt" "$layout"
else
    python3 "$here/check_results.py" "$logs/log.json" "$here/mint-expected-failures.txt" "$layout"
fi

#!/bin/bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The S3 AWS interop bundle (.kiro/specs/s3-compatible-storage/ task 22,
# Requirement 17.5), run by .github/workflows/s3-aws-interop.yml with the
# role scripts/ci-cloud-credentials/aws/s3-interop/ provisions. Against real
# Amazon S3 in us-east-1 and a co-located Kythira layout on the runner it:
#
#   1. makes a KMS key and an SQS queue for the run (interop.py setup);
#   2. runs the checks (interop.py checks): aws s3 sync both ways with
#      checksums and metadata, replication from Kythira to an S3 bucket,
#      SSE-KMS with the real key, notifications to the real queue;
#   3. records the differential's seeds against S3 and replays them against
#      Kythira (tests/differential/; the recordings are the run's artifact,
#      checked in by a pull request of their own);
#   4. runs Ceph s3-tests against S3, with two IAM users of the run's own,
#      and against Kythira, and compares them by test;
#
# then estimates the cost and deletes everything it made, including on
# failure or cancellation. A failed check or a resource it could not
# delete fails the run ($OUT/leftovers.txt); the differential and s3-tests
# comparisons are reports.
#
# Every run needs Clark's go in his own words (the workflow's environment
# asks for a reviewer as well).
#
# Environment:
#   RUN_TAG          unique, lowercase, short (the workflow's run id)
#   S3_GATEWAY_NODE  the daemon (built by the workflow)
#   SUITE_PYTHON     a Python with the evidence boto3 pin
#   OUT              output directory
#   SEEDS            differential seeds to record (default "1 2 3")
#   SKIP_S3TESTS     1 to leave out step 4 (about an hour)
#   AWS_*            the role's credentials (the workflow)

set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
s3dir=$(cd "$here/.." && pwd)
tag=${RUN_TAG:?}
out=${OUT:?}
binary=$(realpath "${S3_GATEWAY_NODE:?}")
py=${SUITE_PYTHON:-python3}
seeds=${SEEDS:-1 2 3}
export AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1
prefix="kyt-s3i-$tag"
work=$(mktemp -d)
mkdir -p "$out/recs"
started=$(date +%s)
status=0
layout_pid=

log() { echo "[$(date -u +%H:%M:%S)] $*"; }

account=$(aws sts get-caller-identity --query Account --output text)
boundary="arn:aws:iam::$account:policy/kyt-s3i-user-boundary"

# shellcheck disable=SC2329  # run by the EXIT trap
teardown() {
    set +e
    log "teardown"
    if [ -n "$layout_pid" ]; then
        kill -TERM "$layout_pid" 2>/dev/null
        wait "$layout_pid" 2>/dev/null
    fi
    "$py" "$here/interop.py" cleanup --prefix "$prefix" --tag "$tag" --out "$out/leftovers.txt"
    "$py" "$here/interop.py" cost --started "$started" --ended "$(date +%s)" --out "$out/cost.md"
    # The nodes' logs, for diagnosing a failed check. The role's keys went
    # in through the environment file; take them out of anything a node
    # may have echoed.
    for f in "$work"/layout/*.log; do
        [ -f "$f" ] || continue
        python3 -I -c '
import os, sys
text = open(sys.argv[1], errors="replace").read()
for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
    if os.environ.get(k):
        text = text.replace(os.environ[k], "<" + k + ">")
open(sys.argv[2], "w").write(text)
' "$f" "$out/kythira-$(basename "$f" .log)-log.txt"
    done
    cat "$out/cost.md"
    rm -rf "$work"
    if [ -s "$out/leftovers.txt" ]; then
        echo "::error::resources left behind (delete them by hand):"
        cat "$out/leftovers.txt"
        exit 1
    fi
    exit "$status"
}
trap teardown EXIT

log "setup"
"$py" "$here/interop.py" setup --prefix "$prefix" --tag "$tag" --out "$work/state.json"

# ── a co-located layout that reaches AWS as the role ─────────────────────────
keys="$work/keys"
echo "AKIAMAINTESTER000001 mainsecretmainsecretmainsecretmainsecr 111111111111 main admin" \
    >"$keys"
k_keys="AKIAMAINTESTER000001:mainsecretmainsecretmainsecretmainsecr"
envfile="$work/node.env"
(
    umask 077
    {
        echo "KYTHIRA_S3_REGION=us-east-1"
        echo "KYTHIRA_S3_OUTBOUND_ACCESS_KEY_ID=$AWS_ACCESS_KEY_ID"
        echo "KYTHIRA_S3_OUTBOUND_SECRET_ACCESS_KEY=$AWS_SECRET_ACCESS_KEY"
        echo "KYTHIRA_S3_OUTBOUND_SESSION_TOKEN=${AWS_SESSION_TOKEN:-}"
        echo "KYTHIRA_S3_WORKER_INTERVAL_SECONDS=1"
    } >"$envfile"
)
layout_out="$work/layout.out"
KYTHIRA_LAYOUT_ENV_FILE="$envfile" python3 "$s3dir/tests/conformance/layout.py" "$binary" \
    co-located "$work/layout" "$keys" >"$layout_out" 2>&1 &
layout_pid=$!
endpoint=
for _ in $(seq 1 600); do
    endpoint=$(sed -n 's/^endpoint //p' "$layout_out" | head -n1)
    [ -n "$endpoint" ] && break
    kill -0 "$layout_pid" 2>/dev/null || break
    sleep 0.1
done
if [ -z "$endpoint" ]; then
    cat "$layout_out"
    echo "::error::the Kythira layout did not start"
    status=1
    exit 1
fi
ca="$work/layout/api-ca.pem"
log "Kythira at $endpoint"

# ── 2. the checks ────────────────────────────────────────────────────────────
log "checks"
if ! "$py" "$here/interop.py" checks --state "$work/state.json" --kythira "$endpoint" \
    --ca "$ca" --keys "$k_keys" --out "$out"; then
    status=1
fi

# ── 3. the differential ──────────────────────────────────────────────────────
log "differential"
diff_py="$s3dir/tests/differential/s3_differential.py"
for seed in $seeds; do
    "$py" "$diff_py" run --real-aws --region us-east-1 --seed "$seed" --steps 300 \
        --bucket-prefix "$prefix-d" --out "$out/recs/aws-seed-$seed.json" ||
        echo "seed $seed: the recording run failed" | tee -a "$out/differential.txt"
done
if compgen -G "$out/recs/aws-seed-*.json" >/dev/null; then
    env -u AWS_SESSION_TOKEN AWS_ACCESS_KEY_ID="${k_keys%%:*}" \
        AWS_SECRET_ACCESS_KEY="${k_keys#*:}" AWS_CA_BUNDLE="$ca" "$py" "$diff_py" compare --endpoint "$endpoint" \
        --recording "$out/recs" --allow "$s3dir/tests/differential/recordings/allow.json" \
        >>"$out/differential.txt" 2>&1 || true
fi
# Nothing account-specific may go into a recording that will be checked in.
if grep -l -e "$account" -e "amazonaws.com" "$out"/recs/*.json 2>/dev/null; then
    echo "::warning::a recording names the account or an AWS host; check it before committing"
fi

# ── 4. s3-tests both ways ────────────────────────────────────────────────────
if [ "${SKIP_S3TESTS:-0}" != 1 ]; then
    log "s3-tests users"
    "$py" "$here/interop.py" users --prefix "$prefix" --boundary "$boundary" \
        --out "$work/users.json"
    "$py" "$here/interop.py" s3tests-conf --users "$work/users.json" --prefix "$prefix" \
        --out "$work/s3tests-aws.conf"
    log "s3-tests against Amazon S3"
    S3TESTS_EXTERNAL_CONF="$work/s3tests-aws.conf" \
        "$s3dir/tests/conformance/run_s3tests.sh" "$binary" aws "$work/s3t" || true
    log "s3-tests against Kythira"
    "$s3dir/tests/conformance/run_s3tests.sh" "$binary" co-located "$work/s3t" || true
    cp "$work/s3t/s3-tests-aws.xml" "$work/s3t/s3-tests-co-located.xml" "$out/" || true
    if [ -s "$out/s3-tests-aws.xml" ] && [ -s "$out/s3-tests-co-located.xml" ]; then
        "$py" "$here/interop.py" compare-s3tests "$out/s3-tests-aws.xml" \
            "$out/s3-tests-co-located.xml" --out "$out/s3-tests.md"
    fi
fi

{
    echo "# S3 AWS interop, run $tag"
    echo
    cat "$out/checks.md" 2>/dev/null || echo "No checks ran."
    echo
    echo "## Differential"
    echo
    echo '```'
    tail -n 40 "$out/differential.txt" 2>/dev/null || echo "no differential"
    echo '```'
    echo
    cat "$out/s3-tests.md" 2>/dev/null || echo "s3-tests: not run"
} >"$out/report.md"
log "done (status $status)"

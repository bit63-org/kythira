#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Runs Ceph s3-tests against a Kythira S3 layout and compares the result
# with the expected failures (.kiro/specs/s3-compatible-storage/ task 21,
# Requirement 17.2).
#
# usage: run_s3tests.sh <s3_gateway_node> <co-located|split> <work dir> [--write]
#
# Fetches s3-tests at the pinned commit into <work dir>/s3-tests, patches
# its teardown for Amazon S3 (s3-tests-teardown.patch), installs
# the pinned packages into <work dir>/venv, starts the layout (layout.py),
# runs the suite with the markers below left out, writes
# <work dir>/s3-tests-<layout>.xml and checks it with check_results.py
# against s3-tests-expected-failures.txt. --write rewrites that file's
# entries for the layout from the run instead of checking.
#
# Environment: S3TESTS_FILTER, a pytest -k expression to run a subset
# (the check then only judges the tests that ran). S3TESTS_EXTERNAL_CONF,
# an s3tests.conf for an endpoint already running (the AWS interop bundle,
# services/s3/aws-interop/, points it at Amazon S3): no layout is started,
# <s3_gateway_node> is ignored, <layout> only names the results file, and
# the results are not checked, since the expected failures are Kythira's.

set -euo pipefail

S3TESTS_REPO=https://github.com/ceph/s3-tests.git
S3TESTS_COMMIT=5b3987116eca0b4b8fa57d6b10f3db57bab196b6

# Left out: features Kythira does not offer (documented in
# services/s3/doc/unsupported.md) or that need a service other than S3
# (IAM, STS, SNS, logging rollover), plus tests Ceph marks as failing on
# AWS itself. Lifecycle expiration and transition tests wait real days
# scaled by an RGW-only debug knob.
EXCLUDED_MARKERS=(
    fails_on_aws appendobject bucket_logging bucket_logging_cleanup
    fails_without_logging_rollover cloud_transition cloud_restore s3select
    sns test_of_sts webidentity_test s3control auth_aws2 iam_account
    iam_cross_account iam_role iam_tenant iam_user role_policy user_policy
    group_policy session_policy abac_test lifecycle_expiration
    lifecycle_transition
)

if [[ $# -lt 3 || $# -gt 4 ]]; then
    awk '/^# Runs Ceph s3-tests/ { p = 1 } /^# Environment:/ { exit } p' "$0" |
        sed 's/^# \{0,1\}//'
    exit 2
fi
binary=$(realpath "$1")
layout=$2
work=$(realpath -m "$3")
mode=${4:-}
here=$(cd "$(dirname "$0")" && pwd)
expected="$here/s3-tests-expected-failures.txt"

mkdir -p "$work"
if [[ ! -d "$work/s3-tests/.git" ]]; then
    git init -q "$work/s3-tests"
    git -C "$work/s3-tests" remote add origin "$S3TESTS_REPO"
fi
if [[ "$(git -C "$work/s3-tests" rev-parse -q --verify HEAD || true)" != "$S3TESTS_COMMIT" ]]; then
    git -C "$work/s3-tests" fetch -q --depth 1 origin "$S3TESTS_COMMIT"
    git -C "$work/s3-tests" checkout -q --detach FETCH_HEAD
fi
# Our teardown fix (s3-tests-teardown.patch), from a clean tree each time
# so a work dir reused by a second run is patched once.
git -C "$work/s3-tests" checkout -q -- .
git -C "$work/s3-tests" apply "$here/s3-tests-teardown.patch"
if [[ ! -x "$work/venv/bin/pytest" ]]; then
    python3 -m venv "$work/venv"
    "$work/venv/bin/pip" install -q -r "$here/s3-tests-requirements.txt"
fi

# Three accounts: main and alt are separate accounts (cross-account
# tests), tenant a third. Kythira's canonical user id is the account id,
# so user_id and display_name are the account.
keys="$work/keys"
cat >"$keys" <<'EOF'
AKIAMAINTESTER000001 mainsecretmainsecretmainsecretmainsecr 111111111111 main admin
AKIAALTTESTER0000002 altsecretaltsecretaltsecretaltsecretalt0 222222222222 alt admin
AKIATENANTTESTER0003 tenantsecrettenantsecrettenantsecretten 333333333333 tenant admin
EOF

external=${S3TESTS_EXTERNAL_CONF:-}
layout_pid=
if [[ -z "$external" ]]; then
    rm -rf "$work/layout-$layout"
    fifo="$work/layout-$layout.out"
    rm -f "$fifo"
    python3 "$here/layout.py" "$binary" "$layout" "$work/layout-$layout" "$keys" >"$fifo" 2>&1 &
    layout_pid=$!
    stop_layout() {
        kill -TERM "$layout_pid" 2>/dev/null || true
        wait "$layout_pid" 2>/dev/null || true
    }
    trap stop_layout EXIT

    endpoint=
    for _ in $(seq 1 600); do
        endpoint=$(sed -n 's/^endpoint //p' "$fifo" | head -n1)
        [[ -n "$endpoint" ]] && break
        if ! kill -0 "$layout_pid" 2>/dev/null; then
            cat "$fifo"
            echo "run_s3tests: layout $layout did not start" >&2
            exit 1
        fi
        sleep 0.1
    done
    [[ -n "$endpoint" ]] || { cat "$fifo"; echo "run_s3tests: no endpoint" >&2; exit 1; }
    port=${endpoint##*:}
fi

conf="$work/s3tests-$layout.conf"
if [[ -n "$external" ]]; then
    cp "$external" "$conf"
else
    cat >"$conf" <<EOF
[DEFAULT]
host = 127.0.0.1
port = $port
is_secure = True
ssl_verify = False

[fixtures]
bucket prefix = kythira-{random}-
iam name prefix = s3-tests-
iam path prefix = /s3-tests/

[s3 main]
display_name = 111111111111
user_id = 111111111111
email = main@kythira.test
api_name = us-east-1
access_key = AKIAMAINTESTER000001
secret_key = mainsecretmainsecretmainsecretmainsecr

[s3 alt]
display_name = 222222222222
user_id = 222222222222
email = alt@kythira.test
access_key = AKIAALTTESTER0000002
secret_key = altsecretaltsecretaltsecretaltsecretalt0

[s3 tenant]
display_name = 333333333333
user_id = 333333333333
email = tenant@kythira.test
access_key = AKIATENANTTESTER0003
secret_key = tenantsecrettenantsecrettenantsecretten
tenant = testx

[iam]
email = main@kythira.test
user_id = 111111111111
access_key = AKIAMAINTESTER000001
secret_key = mainsecretmainsecretmainsecretmainsecr
display_name = 111111111111

[iam root]
access_key = AKIAMAINTESTER000001
secret_key = mainsecretmainsecretmainsecretmainsecr
account_id = 111111111111
user_id = 111111111111
email = main@kythira.test

[iam alt root]
access_key = AKIAALTTESTER0000002
secret_key = altsecretaltsecretaltsecretaltsecretalt0
account_id = 222222222222
user_id = 222222222222
email = alt@kythira.test
EOF
fi

markers=$(printf ' and not %s' "${EXCLUDED_MARKERS[@]}")
markers=${markers# and }
results="$work/s3-tests-$layout.xml"
pytest_args=(-q -p no:cacheprovider --durations=15 -m "$markers" --junitxml "$results"
    s3tests/functional/test_s3.py s3tests/functional/test_headers.py)
if [[ -n "${S3TESTS_FILTER:-}" ]]; then
    pytest_args+=(-k "$S3TESTS_FILTER")
fi
# pytest exits non-zero on any failure; the expected-failures check decides.
# The layout's CA for the tests that use requests or ssl directly. boto3
# itself does not verify (ssl_verify = False above): with verify on it
# reads certifi's bundle and ignores AWS_CA_BUNDLE.
if [[ -n "$external" ]]; then
    # A public endpoint: the system's CAs.
    (cd "$work/s3-tests" && S3TEST_CONF="$conf" "$work/venv/bin/pytest" "${pytest_args[@]}") \
        >"$work/s3-tests-$layout.log" 2>&1 || true
    tail -n 3 "$work/s3-tests-$layout.log"
    exit 0
fi
ca="$work/layout-$layout/api-ca.pem"
(cd "$work/s3-tests" && S3TEST_CONF="$conf" AWS_CA_BUNDLE="$ca" REQUESTS_CA_BUNDLE="$ca" \
    SSL_CERT_FILE="$ca" "$work/venv/bin/pytest" "${pytest_args[@]}") \
    >"$work/s3-tests-$layout.log" 2>&1 || true
tail -n 3 "$work/s3-tests-$layout.log"

if ! kill -0 "$layout_pid" 2>/dev/null; then
    cat "$fifo"
    echo "run_s3tests: layout $layout died during the run" >&2
    exit 1
fi

if [[ "$mode" == "--write" ]]; then
    python3 "$here/check_results.py" --write "$results" "$expected" "$layout"
else
    python3 "$here/check_results.py" "$results" "$expected" "$layout"
fi

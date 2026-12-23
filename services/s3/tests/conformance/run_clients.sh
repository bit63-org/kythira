#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Runs the real S3 clients' scenarios against a Kythira S3 layout
# (.kiro/specs/s3-compatible-storage/ task 21, Requirement 17.3).
#
# usage: run_clients.sh <s3_gateway_node> <co-located|split> <work dir> [client ...]
#
# The scenarios are the wire-evidence ones (services/s3/tests/evidence/
# clients/): each client makes a bucket, uploads small and multipart
# objects, reads them back (byte-compared), lists, copies, presigns,
# deletes and removes the bucket, failing on the first call that does not
# do what S3 does. Here they run against layout.py's gateway instead of
# the recorder, with the main account's keys, so a run proves the client
# works with Kythira end to end. Clients: aws-cli boto3 java go js rclone
# mountpoint (all by default).
#
# Needs, at the versions evidence/README.md lists: aws (CLI v2), a python3
# with boto3, java 17+ and mvn, go, node and npm, rclone, mount-s3 with
# /dev/fuse. The Java, Go and JS clients are built first (that needs the
# network). Virtual-hosted requests need
#
#   127.0.0.1 s3.kythira.test evidence.s3.kythira.test
#
# in /etc/hosts. Mountpoint's CRT reads only the system trust store, so
# its run installs the layout's CA there (through sudo unless root) and
# removes it after.

set -euo pipefail

if [[ $# -lt 3 ]]; then
    sed -n '5,28p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
fi
binary=$(realpath "$1")
layout=$2
work=$(realpath -m "$3")
shift 3
clients=("$@")
if [[ ${#clients[@]} -eq 0 ]]; then
    clients=(aws-cli boto3 java go js rclone mountpoint)
fi
here=$(cd "$(dirname "$0")" && pwd)
evidence=$(cd "$here/../evidence" && pwd)
domain=s3.kythira.test
sudo=()
[[ $EUID -eq 0 ]] || sudo=(sudo)

for h in "$domain" "evidence.$domain"; do
    if [[ $(getent hosts "$h" | awk '{print $1}') != 127.0.0.1 ]]; then
        echo "run_clients: $h must resolve to 127.0.0.1 (see above)" >&2
        exit 2
    fi
done

wanted() {
    local c
    for c in "${clients[@]}"; do [[ $c == "$1" ]] && return 0; done
    return 1
}

# Build while the network is there.
if wanted java; then
    # Retries Maven Central's 429s and falls back to its Google mirror.
    "$here/../../../../scripts/maven-resolve-classpath.sh" "$evidence/clients/java-sdk-v2"
fi
if wanted go; then
    (cd "$evidence/clients/go-sdk-v2" && go build -o go-evidence .)
fi
if wanted js; then
    (cd "$evidence/clients/js-sdk-v3" && npm ci --no-audit --no-fund --silent)
fi

mkdir -p "$work"
keys="$work/keys"
cat >"$keys" <<'EOF'
AKIAMAINTESTER000001 mainsecretmainsecretmainsecretmainsecr 111111111111 main admin
EOF

out="$work/layout-clients-$layout.out"
rm -rf "$work/layout-clients-$layout" "$out"
python3 "$here/layout.py" "$binary" "$layout" "$work/layout-clients-$layout" "$keys" >"$out" 2>&1 &
layout_pid=$!
system_ca=/usr/local/share/ca-certificates/kythira-conformance.crt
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
        echo "run_clients: layout $layout did not start" >&2
        exit 1
    fi
    sleep 0.1
done
[[ -n "$endpoint" ]] || { cat "$out"; echo "run_clients: no endpoint" >&2; exit 1; }
endpoint="https://$domain:${endpoint##*:}"
ca="$work/layout-clients-$layout/api-ca.pem"
rm -f "$work/trust.p12"
keytool -importcert -noprompt -alias kythira -file "$ca" -keystore "$work/trust.p12" \
    -storetype PKCS12 -storepass conformance >/dev/null 2>&1

export AWS_ACCESS_KEY_ID=AKIAMAINTESTER000001
export AWS_SECRET_ACCESS_KEY=mainsecretmainsecretmainsecretmainsecr
export AWS_DEFAULT_REGION=us-east-1 AWS_REGION=us-east-1
unset AWS_SESSION_TOKEN AWS_PROFILE
export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true
export AWS_CA_BUNDLE="$ca" NODE_EXTRA_CA_CERTS="$ca" SSL_CERT_FILE="$ca"
export JAVA_TOOL_OPTIONS="-Djavax.net.ssl.trustStore=$work/trust.p12 -Djavax.net.ssl.trustStorePassword=conformance -Djavax.net.ssl.trustStoreType=PKCS12"
export NO_PROXY="${NO_PROXY:+$NO_PROXY,}.kythira.test,kythira.test"
export no_proxy="${no_proxy:+$no_proxy,}.kythira.test,kythira.test"

py=${EVIDENCE_PYTHON:-python3}
failed=()
run() {
    local name=$1
    shift
    local scratch
    scratch=$(mktemp -d "$work/client-XXXXXX")
    echo "---- $name"
    if EVIDENCE_WORK="$scratch" "$@" "$endpoint" >"$work/client-$layout-$name.log" 2>&1; then
        echo "ok: $name"
    else
        echo "FAILED: $name (last lines of $work/client-$layout-$name.log)"
        tail -n 20 "$work/client-$layout-$name.log"
        failed+=("$name")
    fi
    rm -rf "$scratch"
}

for c in "${clients[@]}"; do
    case $c in
    aws-cli) run aws-cli "$evidence/clients/awscli_v2.sh" ;;
    boto3) EVIDENCE_SIGV2=refused run boto3 "$py" "$evidence/clients/boto3_client.py" ;;
    java) run java "$evidence/clients/run_java.sh" ;;
    go) run go "$evidence/clients/go-sdk-v2/go-evidence" ;;
    js) run js node "$evidence/clients/js-sdk-v3/main.mjs" ;;
    rclone) run rclone "$evidence/clients/rclone.sh" ;;
    mountpoint)
        # Mountpoint mounts a bucket that exists, and trusts only the
        # system store.
        aws --endpoint-url "$endpoint" s3 mb s3://evidence >/dev/null
        "${sudo[@]}" cp "$ca" "$system_ca"
        "${sudo[@]}" update-ca-certificates >/dev/null
        run mountpoint "$evidence/clients/mountpoint.sh"
        aws --endpoint-url "$endpoint" s3 rb --force s3://evidence >/dev/null || true
        ;;
    *)
        echo "run_clients: unknown client $c" >&2
        exit 2
        ;;
    esac
done

if ! kill -0 "$layout_pid" 2>/dev/null; then
    cat "$out"
    echo "run_clients: layout $layout died during the run" >&2
    exit 1
fi
if [[ ${#failed[@]} -gt 0 ]]; then
    echo "run_clients: $layout: failed: ${failed[*]}" >&2
    exit 1
fi
echo "run_clients: $layout: every client passed (${clients[*]})"

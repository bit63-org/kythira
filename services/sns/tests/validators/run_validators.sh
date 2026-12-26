#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The SDKs' message validators verify Kythira's signatures
# (.kiro/specs/sns-compatible-notifications/ task 12, Requirement 12.4).
# AWS's validators fetch SigningCertURL over HTTPS and accept only a host
# matching their pattern, so this runs $SNS_NODE with TLS under a throwaway
# CA and SNS_ENDPOINT=https://localhost:PORT, collects signed deliveries
# from it (collect.py), and hands them to:
#   php  aws/aws-php-sns-message-validator (php/composer.lock)
#   js   sns-validator (js/package-lock.json)
# each with the host pattern set to localhost, as doc/signatures.md says to
# point a validator at Kythira. Every delivery must validate, a tampered
# copy must not, and AWS's default pattern must refuse the Kythira host.
# Needs no AWS account.
#
# Usage: SNS_NODE=... SUITE_PYTHON=... run_validators.sh [php] [js]
#   (both by default; run `composer install` in php/ and `npm ci` in js/
#   first)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
py=${SUITE_PYTHON:-python3}
which=("$@")
[ ${#which[@]} -gt 0 ] || which=(php js)
: "${SNS_NODE:?set SNS_NODE to the sns_node binary}"

export AWS_ACCESS_KEY_ID=AKIDEXAMPLE AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY
export AWS_DEFAULT_REGION=us-east-1 AWS_REGION=us-east-1 AWS_EC2_METADATA_DISABLED=true
unset AWS_SESSION_TOKEN AWS_PROFILE

dir=$(mktemp -d)
pid=""
cleanup() {
  [ -z "$pid" ] || kill "$pid" 2>/dev/null || true
  wait 2>/dev/null || true
  rm -rf -- "$dir"
}
trap cleanup EXIT

# A CA and a leaf for localhost, valid for the run only.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=validators-ca \
  -keyout "$dir/ca.key" -out "$dir/ca.pem" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=localhost \
  -keyout "$dir/node.key" -out "$dir/node.csr" 2>/dev/null
printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n' >"$dir/ext"
openssl x509 -req -in "$dir/node.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" \
  -CAcreateserial -days 1 -extfile "$dir/ext" -out "$dir/node.pem" 2>/dev/null

port=$("$py" -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
SNS_LISTEN=127.0.0.1:$port SNS_ENDPOINT=https://localhost:$port \
  SNS_TLS_CERT=$dir/node.pem SNS_TLS_KEY=$dir/node.key \
  SNS_STATIC_KEYS_FILE=$here/../clients/keys.txt KYTHIRA_LOG_LEVEL=warning \
  SNS_DELIVERY_IDLE_MS=50 "$SNS_NODE" >"$dir/sns.log" 2>&1 &
pid=$!
for _ in $(seq 1 100); do
  (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break
  sleep 0.1
done

"$py" "$here/collect.py" "https://localhost:$port" "$dir/ca.pem" "$dir/deliveries.json" \
  || { tail -n 20 "$dir/sns.log" >&2; exit 1; }

pattern="^localhost(:$port)?\$"
failed=()
for v in "${which[@]}"; do
  echo "== $v"
  case $v in
    php) php -d "openssl.cafile=$dir/ca.pem" "$here/php/validate.php" "$dir/deliveries.json" \
           "/$pattern/" || failed+=(php) ;;
    js) NODE_EXTRA_CA_CERTS=$dir/ca.pem node "$here/js/validate.mjs" "$dir/deliveries.json" \
          "$pattern" || failed+=(js) ;;
    *) echo "unknown validator: $v" >&2; exit 2 ;;
  esac
done
if [ ${#failed[@]} -gt 0 ]; then
  echo "failed: ${failed[*]}" >&2
  exit 1
fi
echo "every validator accepted Kythira's signatures"

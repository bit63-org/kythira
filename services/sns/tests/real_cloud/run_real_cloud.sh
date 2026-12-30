#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The SNS module's real-cloud bundle (.kiro/specs/sns-compatible-
# notifications/ task 12, Requirement 12.4). Every run spends money on
# Clark's AWS account and needs his go in his own words; it reports what
# it made and deletes it.
#
#   differential  ../differential/sns_differential.py against real SNS,
#                 seeds 1 to 3: the recordings CI replays. Written to
#                 $out/recordings/ for review before they are checked in.
#   sqs           a Kythira topic delivering to real SQS queues: standard
#                 and FIFO, raw and wrapped (sns_real_cloud.py sqs).
#   http          a real SNS topic and a Kythira topic delivering the same
#                 messages to one HTTPS endpoint, a Lambda function URL
#                 that logs each request, compared field by field
#                 (sns_real_cloud.py http).
#   bridge        a real SNS topic delivering to a Kythira queue through
#                 the SQS bridge: the SQS bundle's sns part
#                 (services/sqs/tests/real_cloud/run_real_cloud.sh sns),
#                 which needs cloudflared.
#
# The SDKs' message validators are checked in CI instead
# (../validators/), since they need no AWS account.
#
# Usage: run_real_cloud.sh [differential] [sqs] [http] [bridge]   (all by default)
#
# Environment:
#   AWS_PROFILE (or AWS_* keys)  the account to spend on, us-east-1
#   SNS_NODE, SQS_NODE           the sns_node and sqs_node binaries
#   SUITE_PYTHON                 a python with ../evidence/requirements.txt
#   CLOUDFLARED                  for bridge (default: on PATH)
#   REAL_CLOUD_OUT               where logs and the report go (default:
#                                ./sns-real-cloud-<run id>)
#
# The cost is a few hundred SNS API requests, a few dozen SNS and SQS
# deliveries, a few dozen SQS requests, a handful of Lambda invocations and
# a few kilobytes of CloudWatch logs: well under one cent, mostly inside
# the free tiers. The report lists what each part made and whether it was
# deleted.

set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
keys=$here/../clients/keys.txt
py=${SUITE_PYTHON:-python3}
export AWS_DEFAULT_REGION=us-east-1 AWS_REGION=us-east-1 AWS_EC2_METADATA_DISABLED=true

parts=("$@")
[ ${#parts[@]} -gt 0 ] || parts=(differential sqs http bridge)
run_id=$(date -u +%Y%m%d%H%M%S)-$RANDOM
out=${REAL_CLOUD_OUT:-$PWD/sns-real-cloud-$run_id}
mkdir -p "$out"
report=$out/report.md

: "${SNS_NODE:?set SNS_NODE to the sns_node binary}"
: "${SQS_NODE:?set SQS_NODE to the sqs_node binary}"
account=$("$py" -c 'import boto3; print(boto3.client("sts").get_caller_identity()["Account"])') || {
  echo "no AWS credentials (set AWS_PROFILE)" >&2
  exit 2
}

pids=()
# shellcheck disable=SC2329  # the EXIT trap calls it
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -f "$out"/aws-secret "$out"/aws-token "$out"/sqs-secret
}
trap cleanup EXIT

# Distinct ports for the whole run, below the ephemeral range: two bare
# bind(0) picks can return the same port (see scripts/free-port.py).
free_port() { "$py" "$here/../../../../scripts/free-port.py" "$out/ports"; }
wait_port() {
  for _ in $(seq 1 100); do
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

# An in-memory sns_node that delivers to this account's real SQS queues
# with the ambient credentials, and to Kythira SQS for every other queue.
# Not called through $(...): the pid must reach the EXIT cleanup.
sns_endpoint=""
start_sns() {
  local sqs_port port
  sqs_port=$(free_port)
  SQS_LISTEN=127.0.0.1:$sqs_port SQS_ALLOW_PLAINTEXT=1 SQS_STATIC_KEYS_FILE=$keys \
    KYTHIRA_LOG_LEVEL=warning "$SQS_NODE" >"$out/sqs_node.log" 2>&1 &
  pids+=($!)
  wait_port "$sqs_port" || return 1
  # The credentials boto3 resolves, a CI role's session included.
  "$py" - "$out" <<'PY' || return 1
import os, sys
import boto3
c = boto3.Session().get_credentials().get_frozen_credentials()
out = sys.argv[1]
def write(name, value):
    fd = os.open(os.path.join(out, name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(value + "\n")
write("aws-secret", c.secret_key)
write("aws-token", c.token or "")
print(c.access_key, file=open(os.path.join(out, "aws-key-id"), "w"))
PY
  # Read here, in the foreground: a $(...) in the backgrounded command
  # below expands in the child after the fork, which raced the rm that
  # follows it and lost on the first CI run (sns_node started with no key
  # id and refused to start).
  local key_id
  key_id=$(cat "$out/aws-key-id")
  rm -f "$out/aws-key-id"
  local token=()
  [ -s "$out/aws-token" ] && [ "$(tr -d '\n' <"$out/aws-token")" != "" ] \
    && token=(SNS_AWS_SESSION_TOKEN_FILE="$out/aws-token")
  printf '%s\n' wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY >"$out/sqs-secret"
  # The suite's key, but owned by the real account: topics then live in
  # the account of the queues they deliver to, as the same-account case
  # on SNS, where an SQS subscription needs no confirmation. With the
  # suite's 111122223333 every real queue was another account's, so
  # sns_node rightly sent each one a SubscriptionConfirmation instead
  # (and the first run's sqs part read that in place of the messages).
  awk -v acct="$account" '/^#/ || NF == 0 { next } { $3 = acct; print }' "$keys" \
    >"$out/sns-keys.txt"
  port=$(free_port)
  env SNS_LISTEN="127.0.0.1:$port" SNS_ENDPOINT="http://127.0.0.1:$port" SNS_ALLOW_PLAINTEXT=1 \
    SNS_STATIC_KEYS_FILE="$out/sns-keys.txt" KYTHIRA_LOG_LEVEL=warning SNS_DELIVERY_IDLE_MS=50 \
    SNS_SQS_ENDPOINT="http://127.0.0.1:$sqs_port" SNS_SQS_ACCESS_KEY_ID=AKIDEXAMPLE \
    SNS_SQS_SECRET_KEY_FILE="$out/sqs-secret" \
    SNS_AWS_SQS_ACCOUNTS="$account" SNS_AWS_ACCESS_KEY_ID="$key_id" \
    SNS_AWS_SECRET_KEY_FILE="$out/aws-secret" "${token[@]}" \
    "$SNS_NODE" >"$out/sns_node.log" 2>&1 &
  pids+=($!)
  wait_port "$port" || return 1
  sns_endpoint=http://127.0.0.1:$port
}

{
  echo "# SNS real-cloud run $run_id"
  echo
  echo "Account $account, us-east-1, parts: ${parts[*]}."
  echo
} >"$report"

status=0
section() { printf '## %s\n\n%s\n\n' "$1" "$2" >>"$report"; }

for part in "${parts[@]}"; do
  echo "== $part"
  case $part in
    differential)
      mkdir -p "$out/recordings"
      ok=true
      for seed in 1 2 3; do
        "$py" "$here/../differential/sns_differential.py" run --real-aws --region us-east-1 \
          --seed "$seed" --steps 150 --out "$out/recordings/aws-seed-$seed.json" \
          >>"$out/differential.log" 2>&1 || ok=false
      done
      if $ok; then
        section "Differential recordings" "Seeds 1-3 recorded in recordings/ (150 steps each; topics and subscriptions deleted by the tool). Review them, then check them in as services/sns/tests/differential/recordings/."
      else
        section "Differential recordings" "FAILED: see differential.log."
        status=1
      fi
      ;;
    sqs|http)
      if [ -z "$sns_endpoint" ]; then
        start_sns || { section "$part" "FAILED: sns_node did not start (sns_node.log)."; status=1; continue; }
      fi
      if "$py" "$here/sns_real_cloud.py" "$part" --kythira "$sns_endpoint" --region us-east-1 \
           --out "$out" >"$out/$part.log" 2>&1; then
        section "$part" "Passed ($part.json, $part.log); everything it made was deleted."
      else
        problems=$(grep -c '^FAIL' "$out/$part.log")
        if [ "$problems" -gt 0 ]; then
          section "$part" "FAILED: $problems problems, listed in $part.log."
        else
          # No FAIL lines: the part stopped before it could compare (an
          # exception, a refused call), which the log's tail says.
          section "$part" "FAILED: stopped early; the end of $part.log says why: $(tail -n 1 "$out/$part.log")"
        fi
        status=1
      fi
      ;;
    bridge)
      if REAL_CLOUD_OUT=$out/bridge "$here/../../../sqs/tests/real_cloud/run_real_cloud.sh" sns \
           >"$out/bridge.log" 2>&1; then
        section "Bridge" "Passed: the SQS bundle's sns part (bridge/report.md)."
      else
        section "Bridge" "FAILED: bridge.log and bridge/report.md."
        status=1
      fi
      ;;
    *) echo "unknown part: $part" >&2; exit 2 ;;
  esac
done

# Anything left behind: every resource is named kythira-sns-rc-*, the
# differential's kythira-diff-*.
left=$("$py" - <<'PY'
import boto3
sns, sqs = boto3.client("sns"), boto3.client("sqs")
left = [t["TopicArn"] for p in sns.get_paginator("list_topics").paginate() for t in p["Topics"]
        if ":kythira-sns-rc-" in t["TopicArn"] or ":kythira-diff-" in t["TopicArn"]]
left += sqs.list_queues(QueueNamePrefix="kythira-sns-rc-").get("QueueUrls", [])
print("\n".join(left))
PY
)
if [ -n "$left" ]; then
  section "Left behind" "- ${left//$'\n'/$'\n'- }"
  status=1
else
  section "Left behind" "Nothing: no kythira-sns-rc-* or kythira-diff-* topic or queue remains."
fi
section "Cost" "A few hundred SNS requests and a few dozen deliveries, SQS requests and Lambda invocations: well under \$0.01."
cat "$report"
exit $status

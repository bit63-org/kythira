#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The fan-out scenario (README.md) through the AWS CLI v2 (`aws` on PATH,
# or $AWS_CLI), its answers checked with python3.
# Usage: awscli_suite.sh SNS_ENDPOINT SQS_ENDPOINT
set -euo pipefail
sns_endpoint=$1 sqs_endpoint=$2
aws=${AWS_CLI:-aws}
p=suite-awscli
s() { "$aws" --endpoint-url "$sns_endpoint" --no-cli-pager --output json sns "$@"; }
q() { "$aws" --endpoint-url "$sqs_endpoint" --no-cli-pager --output json sqs "$@"; }
fail() { echo "awscli suite: $*" >&2; exit 1; }

queue() {
  local url
  url=$(q create-queue --queue-name "$1" ${2:+--attributes "$2"} --query QueueUrl --output text)
  echo "$url $(q get-queue-attributes --queue-url "$url" --attribute-names QueueArn \
    --query Attributes.QueueArn --output text)"
}
# The queue policy real SQS needs before SNS may send to it.
allow() {
  local policy
  policy=$(printf '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"sns.amazonaws.com"},"Action":"sqs:SendMessage","Resource":"%s","Condition":{"ArnEquals":{"aws:SourceArn":"%s"}}}]}' "$2" "$3")
  q set-queue-attributes --queue-url "$1" --attributes "$(python3 -c \
    'import json,sys; print(json.dumps({"Policy": sys.argv[1]}))' "$policy")"
}
# Receives until $2 messages arrived (deleting each) or $3 seconds (30)
# passed, and prints them as one JSON list.
drain() {
  local url=$1 want=$2 end=$((SECONDS + ${3:-30})) all='[]' out
  while [ "$(python3 -c 'import json,sys; print(len(json.loads(sys.argv[1])))' "$all")" -lt "$want" ] \
      && [ $SECONDS -lt $end ]; do
    out=$(q receive-message --queue-url "$url" --max-number-of-messages 10 --wait-time-seconds 1 \
      --message-attribute-names All)
    [ -n "$out" ] || continue
    while read -r handle; do
      q delete-message --queue-url "$url" --receipt-handle "$handle"
    done < <(python3 -c 'import json,sys
for m in json.loads(sys.argv[1]).get("Messages", []): print(m["ReceiptHandle"])' "$out")
    all=$(python3 -c 'import json,sys
print(json.dumps(json.loads(sys.argv[1]) + json.loads(sys.argv[2]).get("Messages", [])))' "$all" "$out")
  done
  echo "$all"
}
# Runs a python3 check over its arguments; the script exits 1 to fail.
pycheck() { python3 -c "$1" "${@:2}" || fail "$1"; }

read -r raw_url raw_arn < <(queue $p-raw)
read -r env_url env_arn < <(queue $p-env)
read -r fifo_url fifo_arn < <(queue $p.fifo FifoQueue=true,ContentBasedDeduplication=true)

topic=$(s create-topic --name $p --query TopicArn --output text)
fifo=$(s create-topic --name $p.fifo --attributes FifoTopic=true,ContentBasedDeduplication=true \
  --query TopicArn --output text)
allow "$raw_url" "$raw_arn" "$topic"
allow "$env_url" "$env_arn" "$topic"
allow "$fifo_url" "$fifo_arn" "$fifo"

raw_sub=$(s subscribe --topic-arn "$topic" --protocol sqs --notification-endpoint "$raw_arn" \
  --attributes '{"RawMessageDelivery":"true","FilterPolicy":"{\"color\":[\"blue\"]}"}' \
  --return-subscription-arn --query SubscriptionArn --output text)
env_sub=$(s subscribe --topic-arn "$topic" --protocol sqs --notification-endpoint "$env_arn" \
  --return-subscription-arn --query SubscriptionArn --output text)
s subscribe --topic-arn "$fifo" --protocol sqs --notification-endpoint "$fifo_arn" \
  --attributes RawMessageDelivery=true --return-subscription-arn >/dev/null
subs=$(s list-subscriptions-by-topic --topic-arn "$topic" \
  --query 'sort(Subscriptions[].SubscriptionArn)' --output text)
[ "$subs" = "$(printf '%s\n' "$raw_sub" "$env_sub" | sort | paste -sd '\t')" ] \
  || fail "subscriptions $subs"
[ "$(s get-subscription-attributes --subscription-arn "$raw_sub" \
  --query Attributes.RawMessageDelivery --output text)" = true ] || fail "raw delivery attribute"

blue='{"color":{"DataType":"String","StringValue":"blue"}}'
id_one=$(s publish --topic-arn "$topic" --message one --message-attributes "$blue" \
  --query MessageId --output text)
id_two=$(s publish --topic-arn "$topic" --message two \
  --message-attributes '{"color":{"DataType":"String","StringValue":"red"}}' \
  --query MessageId --output text)
id_three=$(s publish --topic-arn "$topic" --message three --subject greeting \
  --query MessageId --output text)
batch=$(s publish-batch --topic-arn "$topic" --publish-batch-request-entries "[
  {\"Id\":\"four\",\"Message\":\"four\",\"MessageAttributes\":$blue},
  {\"Id\":\"five\",\"Message\":\"five\",\"MessageAttributes\":{
    \"color\":{\"DataType\":\"String\",\"StringValue\":\"blue\"},
    \"count\":{\"DataType\":\"Number\",\"StringValue\":\"5\"}}}]")
ids=$(python3 -c 'import json,sys
b = json.loads(sys.argv[1])
if len(b["Successful"]) != 2 or b.get("Failed"): sys.exit(f"batch {b}")
ids = dict(one=sys.argv[2], two=sys.argv[3], three=sys.argv[4])
ids.update({e["Id"]: e["MessageId"] for e in b["Successful"]})
print(json.dumps(ids))' "$batch" "$id_one" "$id_two" "$id_three") || fail "batch $batch"

# The raw queue: only the blue ones, bodies as published, the attributes
# as SQS message attributes.
pycheck 'import json,sys
raw = {m["Body"]: m for m in json.loads(sys.argv[1])}
assert set(raw) == {"one", "four", "five"}, sorted(raw)
assert all(m["MessageAttributes"]["color"]["StringValue"] == "blue" for m in raw.values())
c = raw["five"]["MessageAttributes"]["count"]
assert c["DataType"] == "Number" and c["StringValue"] == "5", c' "$(drain "$raw_url" 3)"

# The envelope queue: every message, in SNS's JSON notification.
pycheck 'import json,sys
ids, topic = json.loads(sys.argv[2]), sys.argv[3]
env = {}
for m in json.loads(sys.argv[1]):
    n = json.loads(m["Body"])
    env[n["Message"]] = n
assert set(env) == set(ids), sorted(env)
for body, n in env.items():
    assert n["Type"] == "Notification" and n["TopicArn"] == topic, n
    assert n["MessageId"] == ids[body], n
    for f in ("Timestamp", "SignatureVersion", "Signature", "SigningCertURL", "UnsubscribeURL"):
        assert n.get(f), (f, n)
assert env["three"].get("Subject") == "greeting", env["three"]
assert env["one"]["MessageAttributes"]["color"] == {"Type": "String", "Value": "blue"}, env["one"]
assert "Subject" not in env["one"], env["one"]' "$(drain "$env_url" 5)" "$ids" "$topic"

# FIFO: one group in order, the repeated body deduplicated.
for body in f-1 f-2 f-1 f-3; do
  s publish --topic-arn "$fifo" --message $body --message-group-id g1 >/dev/null
done
pycheck 'import json,sys
got = [m["Body"] for m in json.loads(sys.argv[1])]
assert got == ["f-1", "f-2", "f-3"], got' "$(drain "$fifo_url" 3)"

# Unsubscribed, the raw queue hears nothing more; the envelope queue still
# does, and hearing it there means the publish was delivered.
s unsubscribe --subscription-arn "$raw_sub"
six=$(s publish --topic-arn "$topic" --message six --message-attributes "$blue" \
  --query MessageId --output text)
pycheck 'import json,sys
got = [json.loads(m["Body"])["MessageId"] for m in json.loads(sys.argv[1])]
assert got == [sys.argv[2]], got' "$(drain "$env_url" 1)" "$six"
pycheck 'import json,sys
left = json.loads(sys.argv[1]) + json.loads(sys.argv[2])
assert not left, left' "$(drain "$raw_url" 1 3)" "$(drain "$fifo_url" 1 3)"

s delete-topic --topic-arn "$topic"
s delete-topic --topic-arn "$fifo"
left=$(s list-topics --query "Topics[?TopicArn=='$topic' || TopicArn=='$fifo'].TopicArn" --output text)
[ -z "$left" ] || fail "topics still listed after delete: $left"
for u in "$raw_url" "$env_url" "$fifo_url"; do q delete-queue --queue-url "$u"; done
echo "awscli suite passed"

#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The real-cloud bundle of .kiro/specs/dynamodb-independent-layers/ task 10
# (Requirement 12.6): Kythira's four-way split layout against real AWS. It
# spends money, so it runs only from real-cloud-tests.yml's dispatch-only
# job, and each run needs Clark's go.
#
#   1. Makes a one-shard Kinesis stream, evidence-stream, with records in
#      it for KCL 3.x to read. The cluster's table keys come from the AWS
#      KMS key in DDB_KMS_OWNED_KEY (KYTHIRA_DYNAMODB_KMS=aws), made once
#      by the operator and tagged kythira:purpose=dynamodb-layers-bundle:
#      the CI role may use only keys with that tag and may tag nothing, so
#      the run cannot bring another key into its reach
#      (scripts/ci-cloud-credentials/aws/README.md, "The dynamodb-layers
#      bundle").
#   2. Runs the AWS CLI, boto3, aws-sdk-java-v2 and the lock client
#      against real AWS DynamoDB, through the recording stub
#      (clients_on_kythira.sh, KYTHIRA_DYNAMODB_LAYOUT=aws).
#   3. Runs the same clients on the split layout (gateway, front end, three
#      data nodes, three segment nodes) with every table key from AWS KMS,
#      then:
#        * KCL 3.x reading evidence-stream from real AWS Kinesis while its
#          lease table, the table's GSI and its worker-metrics entries live
#          on the split cluster;
#        * kinesis_destination_aws.py: a table on the split cluster
#          streaming to a real Kinesis stream it makes and deletes.
#   4. Compares each client's outcomes on AWS and on the split layout
#      (compare_runs.py) and fails on any difference.
#   5. Deletes everything it made, whatever happened: the stream and the
#      clients' tables on AWS (kinesis_destination_aws.py deletes its own
#      stream). Then it prints what the run used, for the cost note.
#
# Needs AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY (and AWS_SESSION_TOKEN for
# a role), AWS_REGION, DDB_KMS_OWNED_KEY (the key's ARN), the aws CLI, and what clients_on_kythira.sh compose
# needs (a container runtime and the dynamodb_gateway_node binary).
#
# Usage:
#   layers_on_aws.sh OUT_DIR

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="$(mkdir -p "${1:?usage: layers_on_aws.sh OUT_DIR}" && cd "$1" && pwd)"
: "${AWS_REGION:?set AWS_REGION}"
: "${AWS_ACCESS_KEY_ID:?set AWS credentials}"
: "${AWS_SECRET_ACCESS_KEY:?set AWS credentials}"
: "${DDB_KMS_OWNED_KEY:?set DDB_KMS_OWNED_KEY to the tagged KMS key ARN}"
export DDB_KMS_OWNED_KEY
export AWS_DEFAULT_REGION="${AWS_REGION}"
runtime="${KYTHIRA_CONTAINER_RUNTIME:-docker}"
base_compose="${KYTHIRA_COMPOSE_COMMAND:-${runtime} compose}"
export KYTHIRA_COMPOSE_COMMAND="${base_compose} -f compose.yml -f compose.aws.yml"
stream=evidence-stream
clients=(aws-cli boto3 java-sdk lock-client)
started="$(date +%s)"
stream_made=""

cleanup() {
    local status=$?
    set +e
    if [ -n "${stream_made}" ]; then
        aws kinesis delete-stream --stream-name "${stream}" --enforce-consumer-deletion &&
            echo "deleted stream ${stream}"
    fi
    # Every table a client made on AWS, should the client have stopped
    # before deleting it.
    python3 - "${out}/aws" <<'EOF' | while read -r table; do
import glob, json, os, sys
names = set()
for path in glob.glob(os.path.join(sys.argv[1], "*.upstream.jsonl")):
    for line in open(path):
        r = json.loads(line)
        if r["operation"] == "CreateTable" and r["status"] == 200:
            names.add(r["body"]["TableName"])
print("\n".join(sorted(names)))
EOF
        [ -n "${table}" ] || continue
        if aws dynamodb delete-table --table-name "${table}" > /dev/null 2>&1; then
            echo "deleted table ${table}"
        fi
    done
    # The run's files go up as an artifact, but a failure should be
    # readable from the job log alone: every refused or failed call each
    # client met, and what the nodes logged at warning or above.
    if [ "${status}" != 0 ]; then
        python3 - "${out}" <<'EOF'
import glob, json, os, sys
for path in sorted(glob.glob(os.path.join(sys.argv[1], "*", "*.upstream.jsonl"))):
    records = [json.loads(line) for line in open(path) if line.strip()]
    side = os.path.relpath(path, sys.argv[1])
    for r in records:
        if r["status"] != 200:
            print("%s: seq %s %s answered %s %s" % (side, r.get("seq"), r["operation"],
                                                    r["status"], json.dumps(r["response"])[:300]))
    if records:
        last = records[-1]
        print("%s: %d calls, the last seq %s %s answered %s"
              % (side, len(records), last.get("seq"), last["operation"], last["status"]))
EOF
        for log in "${out}"/split/nodes*.log; do
            [ -f "${log}" ] || continue
            echo "--- ${log##*/}, warnings and errors ---"
            # Causes first: a 500 names its cause where it is answered.
            # Then the rest, without the transport's retry lines, which
            # every node writes while its peers start and which drowned
            # the one line that mattered in an earlier run.
            grep -E 'InternalServerError|no front end|no leader|deadline|cannot be opened' \
                "${log}" | tail -n 40 || true
            grep -iE 'warn|error|fail|refus' "${log}" \
                | grep -v -e PLAINTEXT -e '\[ErrorHandler\] Retry attempt' | tail -n 60 || true
        done
    fi
    local minutes=$((($(date +%s) - started + 59) / 60))
    python3 - "${out}" "${minutes}" <<'EOF'
import glob, json, os, sys
out, minutes = sys.argv[1], int(sys.argv[2])
calls = 0
for path in glob.glob(os.path.join(out, "aws", "*.upstream.jsonl")):
    calls += sum(1 for _ in open(path))
kinesis = 0
for path in glob.glob(os.path.join(out, "split", "*.kinesis.jsonl")):
    kinesis += sum(1 for _ in open(path))
# us-east-1 list prices: on-demand DynamoDB about $1.25 per million
# writes and $0.25 per million reads (all calls counted as writes here), a
# provisioned Kinesis shard $0.015 an hour, KMS $0.03 per 10,000 requests
# (a few hundred table-key calls at most, so left out). The standing KMS
# key's $1 a month is not this run's.
cost = calls * 1.25e-6 + (minutes / 60) * 0.015
print("cost note: %d minutes, %d DynamoDB calls on AWS, %d Kinesis calls from KCL "
      "3.x, one shard for the run; roughly $%.2f at list prices, plus what "
      "kinesis_destination_aws.py reports for its own stream"
      % (minutes, calls, kinesis, cost))
EOF
    exit "${status}"
}
trap cleanup EXIT

# 1. The table keys' KMS key must answer; then the stream KCL 3.x reads.
aws kms describe-key --key-id "${DDB_KMS_OWNED_KEY}" --query KeyMetadata.KeyState --output text
# The destination's table must be in the stream's account, as on AWS, and
# a cluster's keys name one account, so every evidence key takes the AWS
# account's number.
DDB_EVIDENCE_ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
export DDB_EVIDENCE_ACCOUNT
if aws kinesis describe-stream-summary --stream-name "${stream}" > /dev/null 2>&1; then
    echo "a stream named ${stream} already exists; delete it (a run that did not clean up?)" >&2
    exit 1
fi
aws kinesis create-stream --stream-name "${stream}" --shard-count 1
stream_made=1
aws kinesis wait stream-exists --stream-name "${stream}"
for i in $(seq 1 10); do
    aws kinesis put-record --stream-name "${stream}" --partition-key "k${i}" \
        --data "$(printf 'record %d' "${i}" | base64)" > /dev/null
done
echo "stream ${stream} made with 10 records"

# 2. The clients on AWS.
KYTHIRA_DYNAMODB_LAYOUT=aws "${here}/clients_on_kythira.sh" compose "${out}/aws" "${clients[@]}"

# 3. The same clients, KCL 3.x and the Kinesis destination on the split
#    layout, its table keys from AWS KMS.
KYTHIRA_DYNAMODB_LAYOUT=split "${here}/clients_on_kythira.sh" compose "${out}/split" \
    "${clients[@]}" kcl3 destination-aws

# 4. The answers compared.
python3 "${here}/compare_runs.py" "${out}/aws" "${out}/split" "${clients[@]}"

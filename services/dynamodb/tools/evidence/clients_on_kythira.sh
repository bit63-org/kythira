#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Run every conformance client on Kythira's DynamoDB API
# (.kiro/specs/dynamodb-compatible-api/ tasks 7, 11, 16 and 24), each
# through the recording stub, which passes its DynamoDB and Streams calls
# to Kythira and records what Kythira answered:
#
#   * the AWS CLI, boto3, aws-sdk-java-v2 and the DynamoDB lock client run
#     their evidence flows (task 1), each failing on an error it does not
#     expect;
#   * Terraform applies an aws_dynamodb_table with indexes, TTL, a stream
#     and tags, plans again to find nothing to change, changes it in place
#     and destroys it (clients/terraform);
#   * KCL 2.x and 3.x keep their lease table (and, on KCL 3.x, its
#     LeaseOwnerToLeaseKeyIndex GSI and the coordinator and worker-metrics
#     entries) on Kythira, while the stub stands in for the Kinesis stream;
#   * the Streams Kinesis Adapter (Requirement 14.5) consumes a real
#     Kythira stream: its client writes to a table before and while its KCL
#     3.x worker runs, and fails unless the worker sees every item exactly
#     once.
#
# check_client_runs.py then reads what Kythira answered each client.
#
# Usage:
#   clients_on_kythira.sh compose OUT_DIR [CLIENT...]
#       a three-node cluster and the clients in containers (compose.yml,
#       profile kythira), under $KYTHIRA_CONTAINER_RUNTIME (default docker;
#       podman works rootless).
#   clients_on_kythira.sh native OUT_DIR [CLIENT...]
#       one node and the Java and Python clients on this host (mvn, java
#       17+, and boto3 for boto3); the AWS CLI and Terraform need theirs.
#
# CLIENT names a subset (default all): aws-cli boto3 java-sdk lock-client
# terraform kcl2 kcl3 streams-adapter, and ops-corpus (not in the default),
# which replays the operations corpus recorded against DynamoDB Local
# (../ops-corpus/replay.py) and fails on any answer that differs, and
# destination-aws (compose with compose.aws.yml only, layers_on_aws.sh).
#
# KYTHIRA_DYNAMODB_GATEWAY names the dynamodb_gateway_node binary (default
# build/dynamodb_gateway_node under the checkout).
#
# KYTHIRA_DYNAMODB_LAYOUT=split (compose only) runs the clients on the
# four-service layout instead (.kiro/specs/dynamodb-independent-layers/
# task 9, compose.yml's `split` profile): a gateway, a front end, three
# data nodes and three segment nodes, every call crossing each layer.
#
# KYTHIRA_DYNAMODB_LAYOUT=aws (compose only) runs no cluster: the forwarder
# passes every DynamoDB and Streams call to real AWS in $AWS_REGION, signed
# again with AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and AWS_SESSION_TOKEN,
# so the same clients' answers from AWS can be compared with Kythira's
# (layers_on_aws.sh, task 10). It costs money: run it only through that
# script.

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "${here}/../../../.." && pwd)"
usage="usage: clients_on_kythira.sh compose|native OUT_DIR [CLIENT...]"
mode="${1:?${usage}}"
out="$(mkdir -p "${2:?${usage}}" && cd "$2" && pwd)"
shift 2
rm -f "${out}"/*.jsonl
layout="${KYTHIRA_DYNAMODB_LAYOUT:-co-located}"
gateway="${KYTHIRA_DYNAMODB_GATEWAY:-${root}/build/dynamodb_gateway_node}"
if [ "${layout}" != aws ] && [ ! -x "${gateway}" ]; then
    echo "no dynamodb_gateway_node at ${gateway}; set KYTHIRA_DYNAMODB_GATEWAY" >&2
    exit 2
fi
clients=(aws-cli boto3 java-sdk lock-client terraform kcl2 kcl3 streams-adapter)
if [ "$#" -gt 0 ]; then
    clients=("$@")
fi
# The table the Streams Kinesis Adapter's client creates and reads.
source_table=adapter-source
secret=evidence-secret-not-a-credential

if [ "${mode}" = compose ]; then
    runtime="${KYTHIRA_CONTAINER_RUNTIME:-docker}"
    read -r -a compose <<< "${KYTHIRA_COMPOSE_COMMAND:-${runtime} compose}"
    if [ "${layout}" != aws ]; then
        image_dir="${root}/services/dynamodb/docker/dynamodb_gateway_node"
        mkdir -p "${image_dir}/dist"
        cp "${gateway}" "${image_dir}/dist/dynamodb_gateway_node"
        "${runtime}" build -t kythira-dynamodb-node:dev "${image_dir}"
    fi
    export EVIDENCE_OUT="${out}"
    cd "${here}"
    compose+=(--profile kythira)
    nodes=(ddb-1 ddb-2 ddb-3)
    case "${layout}" in
        co-located) ;;
        aws)
            nodes=()
            export DDB_UPSTREAM="aws:${AWS_REGION:?KYTHIRA_DYNAMODB_LAYOUT=aws needs AWS_REGION}"
            ;;
        split)
            compose+=(--profile split)
            nodes+=(ddb-seg-1 ddb-seg-2 ddb-seg-3 ddb-fe ddb-gw)
            export DDB_DATA_ROLES=data
            export DDB_SEGMENT_NODES="21=ddb-seg-1:8000,22=ddb-seg-2:8000,23=ddb-seg-3:8000"
            export DDB_UPSTREAM=ddb-gw:8000
            ;;
        *)
            echo "KYTHIRA_DYNAMODB_LAYOUT: co-located, split or aws" >&2
            exit 2
            ;;
    esac
    trap '"${compose[@]}" logs "${nodes[@]}" > "${out}/nodes.log" 2>&1 || true;
          "${compose[@]}" down -v --remove-orphans' EXIT
    # --no-deps: the forwarder needs no node when it passes calls to AWS.
    "${compose[@]}" up -d --no-deps "${nodes[@]}" forwarder
    # Freeze the Podman bridge's MAC before clients come and go, or each
    # container joining or leaving can cost the others their DNS for
    # seconds (scripts/pin-bridge-mac.sh). No-op under Docker.
    KYTHIRA_CONTAINER_RUNTIME="${runtime}" "${root}/scripts/pin-bridge-mac.sh" $("${compose[@]}" ps -q)
    # Ready when a request through the forwarder gets an API answer from
    # ddb-2 (its unknown probe key is refused): the stub serves and the node
    # listens. A cluster still electing is fine, since the KCL retries
    # until its CreateTable lands. Polled rather than a compose
    # healthcheck, which rootless Podman runs from systemd timers a CI
    # runner lacks (record.sh).
    probe='
import sys, urllib.error, urllib.request
r = urllib.request.Request("http://127.0.0.1:8000/", data=b"{}", headers={
    "Content-Type": "application/x-amz-json-1.0",
    "X-Amz-Target": "DynamoDB_20120810.ListTables",
    "Authorization": "AWS4-HMAC-SHA256 Credential=EVIDENCE-probe/20260101/us-east-1/dynamodb/aws4_request, SignedHeaders=host, Signature=0"})
try:
    urllib.request.urlopen(r, timeout=5)
except urllib.error.HTTPError as e:
    # Any API answer (the probe signature is refused) means the cluster serves.
    sys.exit(0 if e.code in (400, 403) and b"__type" in e.read() else 1)
'
    ready=0
    for _ in $(seq 1 90); do
        if "${compose[@]}" exec -T forwarder python3 -c "${probe}" > /dev/null 2>&1; then
            ready=1
            break
        fi
        sleep 1
    done
    # The split layout answers the probe at its gateway while the data
    # nodes are still opening their change log volumes; wait until a
    # signed ListTables crosses every layer and is answered.
    served='
import datetime, hashlib, hmac, sys, urllib.request
body = b"{}"
now = datetime.datetime.now(datetime.timezone.utc)
stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
target = "DynamoDB_20120810.ListTables"
headers = {"content-type": "application/x-amz-json-1.0", "host": "127.0.0.1:8000",
           "x-amz-date": stamp, "x-amz-target": target}
signed = ";".join(sorted(headers))
canonical = "\n".join(["POST", "/", ""] + [k + ":" + headers[k] for k in sorted(headers)]
                       + ["", signed, hashlib.sha256(body).hexdigest()])
scope = day + "/us-east-1/dynamodb/aws4_request"
to_sign = "\n".join(["AWS4-HMAC-SHA256", stamp, scope,
                      hashlib.sha256(canonical.encode()).hexdigest()])
key = ("AWS4" + "evidence-secret-not-a-credential").encode()
for part in (day, "us-east-1", "dynamodb", "aws4_request"):
    key = hmac.new(key, part.encode(), hashlib.sha256).digest()
sig = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
headers["authorization"] = ("AWS4-HMAC-SHA256 Credential=EVIDENCE-probe/" + scope +
                            ", SignedHeaders=" + signed + ", Signature=" + sig)
r = urllib.request.Request("http://127.0.0.1:8000/", data=body, headers=headers)
sys.exit(0 if urllib.request.urlopen(r, timeout=30).status == 200 else 1)
'
    if [ "${ready}" = 1 ] && [ "${layout}" = split ]; then
        ready=0
        for _ in $(seq 1 120); do
            if "${compose[@]}" exec -T forwarder python3 -c "${served}" > /dev/null 2>&1; then
                ready=1
                break
            fi
            sleep 1
        done
    fi
    # A node that refuses its settings exits at once, and the forwarder's
    # probe may still be answered by another; every node must be running.
    for n in "${nodes[@]}"; do
        if [ -z "$("${compose[@]}" ps -q --status running "${n}")" ]; then
            ready=0
            echo "${n} is not running" >&2
        fi
    done
    if [ "${ready}" != 1 ]; then
        "${compose[@]}" logs >&2 || true
        echo "the Kythira cluster or the forwarder did not come up" >&2
        exit 1
    fi
    # --no-deps: the nodes and the forwarder are up and answering by now,
    # and a `run` that also brings up its service's dependencies may
    # recreate them. Under rootless Podman it did, right before terraform:
    # the nodes keep no volume, so they came back with empty logs, and the
    # forwarder's upstream (ddb-2) answered three PutItems 500 "no leader
    # answered before the deadline" while the cluster re-formed.
    for c in "${clients[@]}"; do
        case "${c}" in
            aws-cli | boto3 | terraform)
                "${compose[@]}" run --rm --no-deps -e ENDPOINT=http://forwarder:8000 "${c}" ;;
            ops-corpus | destination-aws)
                "${compose[@]}" run --rm --no-deps "${c}" ;;
            *)
                "${compose[@]}" run --rm --no-deps -e ENDPOINT=http://forwarder:8000 \
                    -e SOURCE_TABLE="${source_table}" java "${c}" ;;
        esac
        # Keep the nodes' logs after every client, so a 500 an earlier
        # client met keeps its cause even if a node is ever replaced.
        "${compose[@]}" logs "${nodes[@]}" > "${out}/nodes-after-${c}.log" 2>&1 || true
    done
elif [ "${mode}" = native ]; then
    api_port="${KCL_KYTHIRA_PORT:-8766}"
    stub_port="${EVIDENCE_PORT:-8767}"
    keys=""
    for c in "${clients[@]}"; do
        keys="${keys}${keys:+,}EVIDENCE-${c}:${secret}:000000000000:${c}:admin"
    done
    KYTHIRA_DYNAMODB_BIND=127.0.0.1 KYTHIRA_DYNAMODB_PORT="${api_port}" \
        KYTHIRA_DYNAMODB_INSECURE_PLAINTEXT=1 KYTHIRA_DYNAMODB_STATIC_KEYS="${keys}" \
        "${gateway}" > "${out}/nodes.log" 2>&1 &
    node=$!
    python3 "${here}/recording_stub.py" --port "${stub_port}" --out "${out}" \
        --dynamodb-upstream "127.0.0.1:${api_port}" &
    stub=$!
    trap 'kill ${stub} ${node}' EXIT
    sleep 2
    export ENDPOINT="http://127.0.0.1:${stub_port}"
    export SOURCE_TABLE="${source_table}"
    for c in "${clients[@]}"; do
        case "${c}" in
            aws-cli) sh "${here}/clients/aws_cli.sh" ;;
            boto3) python3 "${here}/clients/boto3_client.py" ;;
            terraform) sh "${here}/clients/terraform/run_terraform.sh" ;;
            ops-corpus)
                python3 "${here}/../ops-corpus/replay.py" "${ENDPOINT}" \
                    "${root}/services/dynamodb/tests/data/ops_corpus.jsonl" ;;
            *) sh "${here}/clients/run_java.sh" "${c}" ;;
        esac
    done
else
    echo "unknown mode ${mode}" >&2
    exit 2
fi
status=0
# The corpus replay and the Kinesis destination run check their own
# answers, refusals they expect included.
checked=()
for c in "${clients[@]}"; do
    case "${c}" in
        ops-corpus | destination-aws) ;;
        *) checked+=("${c}") ;;
    esac
done
if [ "${#checked[@]}" -gt 0 ]; then
    python3 "${here}/check_client_runs.py" "${out}" "${checked[@]}" || status=$?
fi
if [ "${status}" -ne 0 ]; then
    # The artifact keeps nodes.log, but say here why any request was
    # answered 500 (the gateway logs each cause), so the job log alone
    # names it.
    if [ "${mode}" = compose ]; then
        "${compose[@]}" logs "${nodes[@]}" > "${out}/nodes.log" 2>&1 || true
    fi
    grep -h "answered InternalServerError" "${out}"/nodes*.log 2>/dev/null | sort -u >&2 || true
fi
exit "${status}"

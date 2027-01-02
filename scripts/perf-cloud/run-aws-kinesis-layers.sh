#!/usr/bin/env bash
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# The Kinesis hot-shard measurement on separate disks: streams task 8's
# open re-run and the independent-layers task 15 question it leaves
# (.kiro/specs/kinesis-compatible-streams/, .kiro/specs/kinesis-independent-
# layers/). services/kinesis/doc/throughput.md's rows were taken on one
# sandbox whose every process shared one virtual disk. There one group held
# 8 hot shards at the write limit co-located, and 16 behind the four-way
# split, and nobody can yet say how much of either figure is the shared
# disk. This script puts every node on an instance and a gp3 volume of its
# own and takes both rows again with the same load.
#
# Shape 2's structure (run-aws-shape-2.sh), narrowed to this question: the
# run-scoped tag, the EXIT-trap teardown, the instance-local dead-man switch
# and the leak audit are the same; the nodes are kinesis_gateway_node and
# the driver is scripts/perf-cloud/kinesis_hot_shards.py.
#
# Instances (Clark approved one run of this shape on January 2, 2027, at
# about $10 and capped at $15):
#   8 x m7i.xlarge nodes (4 vCPU, 16 GiB: the sandbox's size, so the disk is
#     what changes), each with a 200 GiB gp3 root volume at 6000 IOPS and
#     250 MB/s that holds its data directory and nothing else of note
#   1 x m7i.2xlarge driver, which needs the CPU for one boto3 process a shard
#   one availability zone, so no cross-zone transfer is billed
# Layouts, one after the other on the same instances:
#   co-located  nodes 1-3 with every role; the driver calls each in turn
#   split       nodes 1-3 data, 4-6 segments, 7 front end, 8 gateway, found
#               through KINESIS_MEMBERSHIP; the driver calls the gateway
#
# Usage:
#   scripts/perf-cloud/run-aws-kinesis-layers.sh --binary PATH --run-tag TAG \
#       [--region R] [--shards "4 8 16 32"] [--seconds 60] [--repeat 2] \
#       [--ceiling-minutes 240] [--out-dir DIR] [--ssh-cidr CIDR] [--dry-run] [--keep]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

BINARY=""
RUN_TAG=""
REGION="${AWS_REGION:-us-east-1}"
NODE_TYPE="m7i.xlarge"
DRIVER_TYPE="m7i.2xlarge"
NODES=8
SHARDS="4 8 16 32"
SECONDS_PER_RUN=60
REPEAT=2
LATENCY_ROUNDS=500
CEILING_MINUTES=240
OUT_DIR="kinesis-cloud-results"
SSH_CIDR=""
DRY_RUN=0
KEEP=0
TAG_KEY="kythira-perf-run"
API_PORT=4567
RAFT_PORT=7000

usage() { sed -n '/^# The Kinesis hot-shard/,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "${BASH_SOURCE[0]}"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --binary) BINARY="$2"; shift 2 ;;
        --run-tag) RUN_TAG="$2"; shift 2 ;;
        --region) REGION="$2"; shift 2 ;;
        --shards) SHARDS="$2"; shift 2 ;;
        --seconds) SECONDS_PER_RUN="$2"; shift 2 ;;
        --repeat) REPEAT="$2"; shift 2 ;;
        --ceiling-minutes) CEILING_MINUTES="$2"; shift 2 ;;
        --out-dir) OUT_DIR="$2"; shift 2 ;;
        --ssh-cidr) SSH_CIDR="$2"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --keep) KEEP=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[[ -n "${RUN_TAG}" ]] || { echo "ERROR: --run-tag is required" >&2; exit 2; }
if [[ "${DRY_RUN}" != "1" ]]; then
    [[ -x "${BINARY}" ]] || { echo "ERROR: --binary must be an executable kinesis_gateway_node" >&2; exit 2; }
fi
# The cost cap rests on this ceiling: 9 instances and 8 volumes for at most
# CEILING_MINUTES. 300 minutes is about $12.50 of instances and volumes.
if (( CEILING_MINUTES > 300 )); then
    echo "ERROR: --ceiling-minutes ${CEILING_MINUTES} is above the approved 300" >&2; exit 2
fi
TOTAL=$(( NODES + 1 ))

aws() { command aws --region "${REGION}" "$@"; }

if [[ "${DRY_RUN}" == "1" ]]; then
    cat <<EOF
[dry-run] Nothing is provisioned. This run would, in ${REGION}:
[dry-run]  1. create key pair and security group kythira-${RUN_TAG}
[dry-run]     (tcp/22 from the controller, tcp/${API_PORT},${RAFT_PORT} from the group itself)
[dry-run]  2. launch ${NODES} x ${NODE_TYPE} (200 GiB gp3, 6000 IOPS, 250 MB/s each)
[dry-run]     and 1 x ${DRIVER_TYPE}, one zone, tagged ${TAG_KEY}=${RUN_TAG},
[dry-run]     shutdown-behavior terminate, dead-man shutdown at +${CEILING_MINUTES} min
[dry-run]  3. co-located: nodes 1-3 every role; latency ${LATENCY_ROUNDS} rounds, then
[dry-run]     shards {${SHARDS}} x ${REPEAT} runs of ${SECONDS_PER_RUN} s
[dry-run]  4. split: nodes 1-3 data, 4-6 segments, 7 front end, 8 gateway; the same runs
[dry-run]  5. pull results, vmstat and node logs into ${OUT_DIR}/
[dry-run]  6. terminate everything from an EXIT trap and audit for leaks
EOF
    exit 0
fi

WORK_DIR=$(mktemp -d)
KEY_NAME="kythira-${RUN_TAG}"
SG_NAME="kythira-${RUN_TAG}"
SG_ID=""
KEY_CREATED=0
INSTANCE_IDS=()

teardown() {
    local rc=$?
    set +e
    if [[ "${KEEP}" == "1" ]]; then
        echo "!!! --keep: NOT tearing down. Billing now: ${INSTANCE_IDS[*]:-none} ${SG_ID:-}"
        return $rc
    fi
    echo "=== Teardown ============================================="
    if [[ ${#INSTANCE_IDS[@]} -gt 0 ]]; then
        echo "  terminating ${INSTANCE_IDS[*]}"
        aws ec2 terminate-instances --instance-ids "${INSTANCE_IDS[@]}" >/dev/null 2>&1
        aws ec2 wait instance-terminated --instance-ids "${INSTANCE_IDS[@]}" 2>/dev/null
    fi
    if [[ -n "${SG_ID}" ]]; then
        for _ in 1 2 3 4 5 6; do
            aws ec2 delete-security-group --group-id "${SG_ID}" 2>/dev/null && break
            sleep 10
        done
    fi
    if [[ "${KEY_CREATED}" == "1" ]]; then
        aws ec2 delete-key-pair --key-name "${KEY_NAME}" >/dev/null 2>&1
    fi
    rm -rf "${WORK_DIR}"
    echo "=== Audit ================================================"
    bash "${REPO_ROOT}/scripts/perf-cloud/audit-aws-leaks.sh" "${RUN_TAG}" "${REGION}"
    local audit_rc=$?
    if [[ $rc -eq 0 && $audit_rc -ne 0 ]]; then rc=$audit_rc; fi
    exit $rc
}
trap 'teardown' EXIT

tagspec() { printf 'ResourceType=%s,Tags=[{Key=%s,Value=%s},{Key=Name,Value=kythira-perf-%s}]' \
    "$1" "${TAG_KEY}" "${RUN_TAG}" "${RUN_TAG}"; }

echo "[step] Resolve the Ubuntu 24.04 amd64 AMI"
AMI_ID=$(aws ssm get-parameters \
    --names /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id \
    --query 'Parameters[0].Value' --output text)
[[ -n "${AMI_ID}" && "${AMI_ID}" != "None" ]] || { echo "ERROR: no AMI" >&2; exit 1; }
echo "  ${AMI_ID}"

if [[ -z "${SSH_CIDR}" ]]; then
    MY_IP=$(curl -fsS --max-time 10 https://api.ipify.org || true)
    [[ -n "${MY_IP}" ]] || { echo "ERROR: no public address; pass --ssh-cidr (never 0.0.0.0/0)" >&2; exit 1; }
    SSH_CIDR="${MY_IP}/32"
fi

VPC_ID=$(aws ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)
SUBNET=$(aws ec2 describe-subnets --filters "Name=vpc-id,Values=${VPC_ID}" "Name=default-for-az,Values=true" \
    --query 'sort_by(Subnets,&AvailabilityZone)[0].SubnetId' --output text)
[[ -n "${SUBNET}" && "${SUBNET}" != "None" ]] || { echo "ERROR: no default subnet" >&2; exit 1; }

echo "[step] Key pair and security group"
aws ec2 create-key-pair --key-name "${KEY_NAME}" --tag-specifications "$(tagspec key-pair)" \
    --query 'KeyMaterial' --output text > "${WORK_DIR}/id_rsa"
chmod 600 "${WORK_DIR}/id_rsa"
KEY_CREATED=1
SG_ID=$(aws ec2 create-security-group --group-name "${SG_NAME}" \
    --description "kythira kinesis layers measurement, run ${RUN_TAG}" --vpc-id "${VPC_ID}" \
    --tag-specifications "$(tagspec security-group)" --query 'GroupId' --output text)
aws ec2 authorize-security-group-ingress --group-id "${SG_ID}" --protocol tcp --port 22 --cidr "${SSH_CIDR}" >/dev/null
for port in "${API_PORT}" "${RAFT_PORT}"; do
    aws ec2 authorize-security-group-ingress --group-id "${SG_ID}" --protocol tcp --port "${port}" \
        --source-group "${SG_ID}" >/dev/null
done

echo "[step] Launch ${TOTAL} instances (dead-man at +${CEILING_MINUTES} min)"
USER_DATA="#!/bin/bash
shutdown -h +${CEILING_MINUTES} 'kythira kinesis measurement dead-man switch'"
launch_one() {
    local itype="$1" role="$2" disk="$3"
    aws ec2 run-instances --image-id "${AMI_ID}" --instance-type "${itype}" \
        --key-name "${KEY_NAME}" --security-group-ids "${SG_ID}" --subnet-id "${SUBNET}" \
        --instance-initiated-shutdown-behavior terminate \
        --metadata-options "HttpTokens=required,HttpEndpoint=enabled" \
        --block-device-mappings "[{\"DeviceName\":\"/dev/sda1\",\"Ebs\":${disk}}]" \
        --user-data "${USER_DATA}" \
        --tag-specifications \
            "ResourceType=instance,Tags=[{Key=${TAG_KEY},Value=${RUN_TAG}},{Key=Name,Value=kythira-perf-${RUN_TAG}-${role}},{Key=kythira-role,Value=${role}}]" \
            "$(tagspec volume)" \
        --count 1 --query 'Instances[0].InstanceId' --output text
}
NODE_DISK='{"VolumeSize":200,"VolumeType":"gp3","Iops":6000,"Throughput":250,"DeleteOnTermination":true}'
DRIVER_DISK='{"VolumeSize":30,"VolumeType":"gp3","DeleteOnTermination":true}'
for (( i = 1; i <= NODES; ++i )); do
    INSTANCE_IDS+=("$(launch_one "${NODE_TYPE}" "node-${i}" "${NODE_DISK}")")
done
INSTANCE_IDS+=("$(launch_one "${DRIVER_TYPE}" driver "${DRIVER_DISK}")")
aws ec2 wait instance-running --instance-ids "${INSTANCE_IDS[@]}"

PUB=(); PRIV=()
for id in "${INSTANCE_IDS[@]}"; do
    read -r pub priv <<<"$(aws ec2 describe-instances --instance-ids "${id}" \
        --query 'Reservations[0].Instances[0].[PublicIpAddress,PrivateIpAddress]' --output text)"
    PUB+=("${pub}"); PRIV+=("${priv}")
done
DRIVER=${NODES}   # index of the driver in PUB/PRIV; nodes are 0..NODES-1 (node id = index + 1)

SSH_OPTS=(-i "${WORK_DIR}/id_rsa" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
          -o LogLevel=ERROR -o ConnectTimeout=10 -o ServerAliveInterval=30)
on() { local idx="$1"; shift; ssh "${SSH_OPTS[@]}" "ubuntu@${PUB[$idx]}" "$@"; }
put() { local idx="$1" src="$2" dst="$3"; scp "${SSH_OPTS[@]}" -q "${src}" "ubuntu@${PUB[$idx]}:${dst}"; }

echo "[step] Wait for SSH"
for (( i = 0; i < TOTAL; ++i )); do
    for attempt in $(seq 1 60); do
        on "$i" true 2>/dev/null && break
        [[ "${attempt}" == 60 ]] && { echo "ERROR: no ssh on ${PUB[$i]}" >&2; exit 1; }
        sleep 5
    done
done

mkdir -p "${OUT_DIR}"
echo "[step] Ship the binary and the driver"
for (( i = 0; i < NODES; ++i )); do
    put "$i" "${BINARY}" /tmp/kinesis_gateway_node
    put "$i" "${REPO_ROOT}/services/kinesis/tests/docker/keys.txt" /tmp/keys
    # Every library resolved on the instance, or the run stops here having
    # spent minutes rather than discovering it at the first start.
    if on "$i" "ldd /tmp/kinesis_gateway_node | grep 'not found'"; then
        echo "ERROR: the binary needs libraries the instance lacks" >&2; exit 1
    fi
done
put "${DRIVER}" "${REPO_ROOT}/scripts/perf-cloud/kinesis_hot_shards.py" /tmp/kinesis_hot_shards.py
put "${DRIVER}" "${REPO_ROOT}/services/kinesis/tests/docker/keys.txt" /tmp/keys
on "${DRIVER}" "sudo DEBIAN_FRONTEND=noninteractive apt-get -qq update && \
    sudo DEBIAN_FRONTEND=noninteractive apt-get -qq install -y python3-boto3 >/dev/null"
for (( i = 0; i < NODES; ++i )); do
    on "$i" "sudo DEBIAN_FRONTEND=noninteractive apt-get -qq install -y sysstat >/dev/null 2>&1 || true"
done

addr() { echo "${PRIV[$(( $1 - 1 ))]}"; }
PEERS="1=http://$(addr 1):${RAFT_PORT},2=http://$(addr 2):${RAFT_PORT},3=http://$(addr 3):${RAFT_PORT}"
MEMBERSHIP="1=$(addr 1):${API_PORT},2=$(addr 2):${API_PORT},3=$(addr 3):${API_PORT}"
SEGMENTS="4=$(addr 4):${API_PORT},5=$(addr 5):${API_PORT},6=$(addr 6):${API_PORT}"

# start_node ID ROLES [KEY=VALUE...]: one node under systemd-run, never an
# `ssh host "cmd &"`, which holds the ssh session open until the command ends.
start_node() {
    local id="$1" roles="$2"; shift 2
    local env=(KYTHIRA_NODE_ID="${id}" KYTHIRA_PEERS="${PEERS}" KYTHIRA_RAFT_BIND=0.0.0.0
               KYTHIRA_RAFT_PORT="${RAFT_PORT}" KYTHIRA_ALLOW_PLAINTEXT_RAFT=true
               KINESIS_ROLES="${roles}" KINESIS_LISTEN="0.0.0.0:${API_PORT}"
               KINESIS_ADVERTISE="$(addr "${id}"):${API_PORT}" KINESIS_ALLOW_PLAINTEXT=true
               KINESIS_DATA_DIR=/var/lib/kinesis KINESIS_STATIC_KEYS_FILE=/tmp/keys
               KINESIS_FORWARD_SECRET=kinesis-cloud-measure-forward-secret KINESIS_DISK_FLOOR_BYTES=0
               KYTHIRA_LOG_LEVEL=warning "$@")
    local props=()
    for e in "${env[@]}"; do props+=(--setenv="${e}"); done
    on "$(( id - 1 ))" "sudo mkdir -p /var/lib/kinesis && sudo systemd-run --unit kinesis-node \
        --property=LimitNOFILE=65536 $(printf '%q ' "${props[@]}") /tmp/kinesis_gateway_node"
}

stop_all() {
    for (( i = 0; i < NODES; ++i )); do
        on "$i" "sudo systemctl stop kinesis-node 2>/dev/null; sudo systemctl reset-failed kinesis-node 2>/dev/null; sudo rm -rf /var/lib/kinesis" || true
    done
}

wait_ready() {
    local endpoint="$1"
    for _ in $(seq 1 90); do
        if on "${DRIVER}" "curl -fsS --max-time 2 http://${endpoint}/healthz >/dev/null"; then return 0; fi
        sleep 2
    done
    echo "ERROR: ${endpoint} never became healthy" >&2
    return 1
}

drive() {
    local layout="$1" endpoints="$2"
    local out="${OUT_DIR}/${layout}.jsonl"
    on "${DRIVER}" "python3 /tmp/kinesis_hot_shards.py --endpoints ${endpoints} --keys /tmp/keys \
        --label ${layout} latency --rounds ${LATENCY_ROUNDS}" | tee -a "${out}"
    for n in ${SHARDS}; do
        for r in $(seq 1 "${REPEAT}"); do
            # Disk and CPU on data node 1 during the run, beside its row.
            on 0 "nohup iostat -dxm 5 $(( SECONDS_PER_RUN / 5 + 2 )) > /tmp/iostat-${layout}-${n}-${r}.txt 2>&1 &" || true
            on "${DRIVER}" "python3 /tmp/kinesis_hot_shards.py --endpoints ${endpoints} --keys /tmp/keys \
                --label ${layout}-run${r} throughput --shards ${n} --seconds ${SECONDS_PER_RUN}" | tee -a "${out}"
            scp "${SSH_OPTS[@]}" -q "ubuntu@${PUB[0]}:/tmp/iostat-${layout}-${n}-${r}.txt" "${OUT_DIR}/" || true
        done
    done
    for (( i = 0; i < NODES; ++i )); do
        on "$i" "sudo journalctl -u kinesis-node --no-pager 2>/dev/null | tail -500" \
            > "${OUT_DIR}/${layout}-node-$(( i + 1 )).log" 2>/dev/null || true
    done
}

echo "=== Co-located: three nodes with every role =============="
for id in 1 2 3; do start_node "${id}" gateway,front_end,data,segments; done
for id in 1 2 3; do wait_ready "$(addr "${id}"):${API_PORT}"; done
sleep 10
drive colocated "$(addr 1):${API_PORT},$(addr 2):${API_PORT},$(addr 3):${API_PORT}"
stop_all

echo "=== Split: data, segments, front end, gateway ============"
for id in 4 5 6; do start_node "${id}" segments KINESIS_SEGMENT_NODES="${SEGMENTS}" KINESIS_MEMBERSHIP="${MEMBERSHIP}"; done
for id in 1 2 3; do start_node "${id}" data KINESIS_SEGMENT_NODES="${SEGMENTS}" KINESIS_MEMBERSHIP="${MEMBERSHIP}"; done
# The static lists are seeds beside the membership group, as in the
# container split profile; node 7 is a front end with its own gateway role,
# node 8 the client-facing gateway in front of it.
start_node 7 gateway,front_end KINESIS_MEMBERSHIP="${MEMBERSHIP}" \
    KINESIS_DATA_NODES="$(addr 1):${API_PORT},$(addr 2):${API_PORT},$(addr 3):${API_PORT}"
start_node 8 gateway KINESIS_MEMBERSHIP="${MEMBERSHIP}" KINESIS_FRONT_ENDS="$(addr 7):${API_PORT}"
for id in 1 2 3 4 5 6 7 8; do wait_ready "$(addr "${id}"):${API_PORT}"; done
sleep 15
drive split "$(addr 8):${API_PORT}"

{
    echo "region=${REGION} node_type=${NODE_TYPE} driver_type=${DRIVER_TYPE}"
    echo "node_disk=${NODE_DISK}"
    echo "shards=${SHARDS} seconds=${SECONDS_PER_RUN} repeat=${REPEAT} latency_rounds=${LATENCY_ROUNDS}"
    on 0 "lscpu | grep 'Model name'; uname -r"
} > "${OUT_DIR}/setup.txt" 2>&1 || true
echo "Results in ${OUT_DIR}/"

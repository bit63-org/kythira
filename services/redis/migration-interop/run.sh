#!/bin/bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The real-cloud migration bundle (.kiro/specs/redis-migration-tooling/
# task 10, Requirement 14.2), run by
# .github/workflows/redis-migration-interop.yml with the role
# scripts/ci-cloud-credentials/aws/redis-interop/ provisions (the same
# role as the AWS interop bundle; its resources are named kyt-ri-mig-*).
#
# It creates an ElastiCache Redis OSS 7.1 cache (cluster mode off, one
# cache.t4g.micro node) and a MemoryDB Valkey cluster (one db.t4g.small
# node), each with a password user and an IAM user, then a runner
# instance in their VPC (runner-job.sh) with Kythira on it, and serves the
# runner's steps:
#
#   backups   snapshot both sources once the runner has seeded them,
#             export the snapshots to S3 and hand the runner presigned
#             URLs of the files to import and verify;
#   in_*, out_*  a fresh IAM auth token for each bulk copy;
#   restored  seed a new ElastiCache cache and MemoryDB cluster from the
#             RDB files the runner exported from Kythira, for it to
#             verify.
#
# It writes the report and a cost estimate and deletes everything it
# made, including on failure or cancellation; a resource it could not
# delete fails the run and is listed in $OUT/leftovers.txt.
#
# Every run needs Clark's go in his own words (the workflow's environment
# asks for a reviewer as well).
#
# Environment:
#   AWS_REGION      where to run (the credentials come from the workflow)
#   RUN_TAG         unique, lowercase, short (the workflow's run id)
#   IMAGE_TAR       docker save of kythira-redis-migration:interop, gzip
#   OUT             output directory
#   RUNNER_MINUTES  how long the whole runner job may take (default 120)

set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
helpers="$here/../aws-interop/aws_helpers.py"
region=${AWS_REGION:?}
tag=${RUN_TAG:?}
out=${OUT:?}
image=${IMAGE_TAR:?}
runner_minutes=${RUNNER_MINUTES:-120}
prefix="kyt-ri-mig-$tag"
tags="Key=kythira:redis-interop,Value=$tag"
mkdir -p "$out"
started=$(date +%s)

account=$(aws sts get-caller-identity --query Account --output text)
bucket="$prefix-$account"
password=$(openssl rand -hex 24)
instance=""
sg=""
ec_iam="$prefix-ec-iam"   # ElastiCache IAM users' names equal their ids
mdb_app="$prefix-app"
mdb_iam="$prefix-iam"

log() { echo "[$(date -u +%H:%M:%S)] $*"; }

# ── teardown: everything named after this run, whatever state it got to ─────
# shellcheck disable=SC2329  # run by the EXIT trap
teardown() {
    set +e
    log "teardown"
    [ -n "$instance" ] && aws ec2 terminate-instances --instance-ids "$instance" >/dev/null
    # AWS refuses to delete a cache that is still creating or
    # snapshotting, so each pass asks again for whatever is still there.
    local deadline=$(($(date +%s) + 3000))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        local busy=0
        for rg in "$prefix-ec" "$prefix-ecr"; do
            if aws elasticache describe-replication-groups --replication-group-id "$rg" \
                >/dev/null 2>&1; then
                busy=1
                aws elasticache delete-replication-group --replication-group-id "$rg" \
                    >/dev/null 2>&1
            fi
        done
        for c in "$prefix" "$prefix-r"; do
            if aws memorydb describe-clusters --cluster-name "$c" >/dev/null 2>&1; then
                busy=1
                aws memorydb delete-cluster --cluster-name "$c" >/dev/null 2>&1
            fi
        done
        for s in $(aws elasticache describe-snapshots \
            --query "Snapshots[?starts_with(SnapshotName, '$prefix')].SnapshotName" \
            --output text 2>/dev/null); do
            busy=1
            aws elasticache delete-snapshot --snapshot-name "$s" >/dev/null 2>&1
        done
        for s in $(aws memorydb describe-snapshots \
            --query "Snapshots[?starts_with(Name, '$prefix')].Name" --output text 2>/dev/null); do
            busy=1
            aws memorydb delete-snapshot --snapshot-name "$s" >/dev/null 2>&1
        done
        [ "$busy" = 0 ] && break
        sleep 20
    done
    aws elasticache delete-user-group --user-group-id "$prefix-ec" >/dev/null 2>&1
    aws elasticache delete-cache-subnet-group --cache-subnet-group-name "$prefix" \
        >/dev/null 2>&1
    # A user still in a group cannot be deleted, and groups take minutes
    # to go (see aws-interop/run.sh): wait for the group, then the users.
    deadline=$(($(date +%s) + 900))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        aws elasticache describe-user-groups --user-group-id "$prefix-ec" >/dev/null 2>&1 ||
            break
        sleep 20
    done
    local users
    users=$(aws elasticache describe-users \
        --query "Users[?starts_with(UserId, '$prefix')].UserId" --output text 2>/dev/null)
    for u in $users; do
        aws elasticache delete-user --user-id "$u" >/dev/null 2>&1
    done
    deadline=$(($(date +%s) + 600))
    while [ -n "$users" ] && [ "$(date +%s)" -lt "$deadline" ]; do
        [ -z "$(aws elasticache describe-users \
            --query "Users[?starts_with(UserId, '$prefix')].UserId" \
            --output text 2>/dev/null)" ] && break
        sleep 20
    done
    # An ACL stays busy for a while after its clusters go.
    deadline=$(($(date +%s) + 900))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        local left=0
        if aws memorydb describe-acls --acl-name "$prefix" >/dev/null 2>&1; then
            left=1
            aws memorydb delete-acl --acl-name "$prefix" >/dev/null 2>&1
        fi
        for u in "$mdb_app" "$mdb_iam"; do
            if aws memorydb describe-users --user-name "$u" >/dev/null 2>&1; then
                left=1
                aws memorydb delete-user --user-name "$u" >/dev/null 2>&1
            fi
        done
        if aws memorydb describe-subnet-groups --subnet-group-name "$prefix" \
            >/dev/null 2>&1; then
            left=1
            aws memorydb delete-subnet-group --subnet-group-name "$prefix" >/dev/null 2>&1
        fi
        [ "$left" = 0 ] && break
        sleep 20
    done
    [ -n "$instance" ] && aws ec2 wait instance-terminated --instance-ids "$instance"
    if [ -n "$sg" ]; then
        # Interfaces of deleted caches linger for a few minutes.
        for _ in $(seq 1 30); do
            aws ec2 delete-security-group --group-id "$sg" >/dev/null 2>&1 && break
            sleep 20
        done
    fi
    aws s3 rb "s3://$bucket" --force >/dev/null 2>&1

    # What is still there fails the run.
    : >"$out/leftovers.txt"
    for rg in "$prefix-ec" "$prefix-ecr"; do
        aws elasticache describe-replication-groups --replication-group-id "$rg" \
            >/dev/null 2>&1 && echo "replication group $rg" >>"$out/leftovers.txt"
    done
    aws elasticache describe-snapshots \
        --query "Snapshots[?starts_with(SnapshotName, '$prefix')].SnapshotName" \
        --output text | tr '\t' '\n' | sed '/^$/d; s/^/elasticache snapshot /' \
        >>"$out/leftovers.txt"
    aws elasticache describe-user-groups --user-group-id "$prefix-ec" >/dev/null 2>&1 &&
        echo "user group $prefix-ec" >>"$out/leftovers.txt"
    aws elasticache describe-cache-subnet-groups --cache-subnet-group-name "$prefix" \
        >/dev/null 2>&1 && echo "cache subnet group $prefix" >>"$out/leftovers.txt"
    aws elasticache describe-users --query "Users[?starts_with(UserId, '$prefix')].UserId" \
        --output text | tr '\t' '\n' | sed '/^$/d; s/^/elasticache user /' >>"$out/leftovers.txt"
    for c in "$prefix" "$prefix-r"; do
        aws memorydb describe-clusters --cluster-name "$c" >/dev/null 2>&1 &&
            echo "memorydb cluster $c" >>"$out/leftovers.txt"
    done
    aws memorydb describe-snapshots --query "Snapshots[?starts_with(Name, '$prefix')].Name" \
        --output text | tr '\t' '\n' | sed '/^$/d; s/^/memorydb snapshot /' \
        >>"$out/leftovers.txt"
    aws memorydb describe-acls --acl-name "$prefix" >/dev/null 2>&1 &&
        echo "memorydb acl $prefix" >>"$out/leftovers.txt"
    for u in "$mdb_app" "$mdb_iam"; do
        aws memorydb describe-users --user-name "$u" >/dev/null 2>&1 &&
            echo "memorydb user $u" >>"$out/leftovers.txt"
    done
    aws memorydb describe-subnet-groups --subnet-group-name "$prefix" >/dev/null 2>&1 &&
        echo "memorydb subnet group $prefix" >>"$out/leftovers.txt"
    if [ -n "$sg" ] && aws ec2 describe-security-groups --group-ids "$sg" >/dev/null 2>&1; then
        echo "security group $sg" >>"$out/leftovers.txt"
    fi
    aws s3api head-bucket --bucket "$bucket" >/dev/null 2>&1 &&
        echo "bucket $bucket" >>"$out/leftovers.txt"

    python3 "$helpers" cost --bundle migration --started "$started" --ended "$(date +%s)" \
        >"$out/cost.md"
    cat "$out/cost.md"
    if [ -s "$out/leftovers.txt" ]; then
        echo "::error::resources left behind (delete them by hand):"
        cat "$out/leftovers.txt"
        exit 1
    fi
    log "everything deleted"
}
trap teardown EXIT

wait_for_status() {  # description, wanted status, command printing the status
    local what=$1 wanted=$2
    shift 2
    local status last=""
    for _ in $(seq 1 120); do
        status=$("$@" 2>/dev/null || echo "?")
        [ "$status" = "$wanted" ] && return 0
        [ "$status" != "$last" ] && log "$what: $status"
        last=$status
        case $status in *fail*) break ;; esac
        sleep 20
    done
    echo "::error::$what never became $wanted (last status: $status)"
    return 1
}
events() {  # what each service said about this run's resources
    aws elasticache describe-events --duration 240 --query \
        "Events[?starts_with(SourceIdentifier, '$prefix')].[Date, SourceIdentifier, Message]" \
        --output text 2>/dev/null || true
    aws memorydb describe-events --duration 240 --query \
        "Events[?starts_with(SourceName, '$prefix')].[Date, SourceName, Message]" \
        --output text 2>/dev/null || true
}

# ── network ─────────────────────────────────────────────────────────────────
vpc=$(aws ec2 describe-vpcs --filters Name=isDefault,Values=true \
    --query 'Vpcs[0].VpcId' --output text)
# As in aws-interop/run.sh: MemoryDB is not offered in every zone (zone
# ids, not names), and subnets sorted by zone keep runs alike.
unsupported_zone_ids=${KYTHIRA_REDIS_UNSUPPORTED_ZONE_IDS:-use1-az3}
read -r -a subnets <<<"$(aws ec2 describe-subnets \
    --filters "Name=vpc-id,Values=$vpc" Name=default-for-az,Values=true \
    --query 'sort_by(Subnets, &AvailabilityZone)[].[SubnetId, AvailabilityZoneId]' \
    --output text | awk -v skip=" $unsupported_zone_ids " 'index(skip, " " $2 " ") == 0 { print $1 }' |
    tr '\n' ' ')"
[ "${#subnets[@]}" -ge 2 ] || { log "fewer than two usable default subnets"; exit 1; }
runner_subnet=""
for z in $(aws ec2 describe-instance-type-offerings --location-type availability-zone \
    --filters Name=instance-type,Values=t3.medium --query 'InstanceTypeOfferings[].Location' \
    --output text); do
    runner_subnet=$(aws ec2 describe-subnets --filters "Name=vpc-id,Values=$vpc" \
        Name=default-for-az,Values=true "Name=availability-zone,Values=$z" \
        --query 'Subnets[0].SubnetId' --output text)
    [ "$runner_subnet" != None ] && break
done
log "default VPC $vpc, subnets ${subnets[*]}, runner in $runner_subnet"
sg=$(aws ec2 create-security-group --group-name "$prefix" --vpc-id "$vpc" \
    --description "Kythira Redis migration interop run $tag" \
    --tag-specifications "ResourceType=security-group,Tags=[{$tags}]" \
    --query GroupId --output text)
aws ec2 authorize-security-group-ingress --group-id "$sg" \
    --ip-permissions "IpProtocol=tcp,FromPort=6379,ToPort=6379,UserIdGroupPairs=[{GroupId=$sg}]" \
    >/dev/null

# ── ElastiCache Redis OSS 7.1, cluster mode off, one node ───────────────────
# A Redis OSS user group needs a user named default; the IAM user is the
# one the bulk copies sign in as (Requirement 10.2's IAM form).
aws elasticache create-user --user-id "$prefix-ec-default" --user-name default \
    --engine redis --no-password-required --access-string "off ~* -@all" --tags "$tags" >/dev/null
aws elasticache create-user --user-id "$prefix-ec-app" --user-name app --engine redis \
    --passwords "$password" --access-string "on ~* &* +@all" --tags "$tags" >/dev/null
aws elasticache create-user --user-id "$ec_iam" --user-name "$ec_iam" --engine redis \
    --authentication-mode Type=iam --access-string "on ~* &* +@all" --tags "$tags" >/dev/null
aws elasticache create-user-group --user-group-id "$prefix-ec" --engine redis \
    --user-ids "$prefix-ec-default" "$prefix-ec-app" "$ec_iam" --tags "$tags" >/dev/null
aws elasticache create-cache-subnet-group --cache-subnet-group-name "$prefix" \
    --cache-subnet-group-description "Kythira Redis migration interop run $tag" \
    --subnet-ids "${subnets[@]}" --tags "$tags" >/dev/null
aws elasticache wait user-group-active --user-group-id "$prefix-ec" 2>/dev/null || sleep 60
# ec_create NAME [extra arguments]: the source, and later the restored copy.
ec_create() {
    aws elasticache create-replication-group --replication-group-id "$1" \
        --replication-group-description "Kythira Redis migration interop run $tag" \
        --engine redis --engine-version 7.1 --cache-node-type cache.t4g.micro \
        --num-cache-clusters 1 --cache-subnet-group-name "$prefix" \
        --security-group-ids "$sg" --transit-encryption-enabled \
        --user-group-ids "$prefix-ec" --tags "$tags" "${@:2}" >/dev/null
}
ec_create "$prefix-ec"
log "ElastiCache cache requested"

# ── MemoryDB Valkey, one node ───────────────────────────────────────────────
aws memorydb create-user --user-name "$mdb_app" --access-string "on ~* &* +@all" \
    --authentication-mode "Type=password,Passwords=$password" --tags "$tags" >/dev/null
aws memorydb create-user --user-name "$mdb_iam" --access-string "on ~* &* +@all" \
    --authentication-mode Type=iam --tags "$tags" >/dev/null
aws memorydb create-acl --acl-name "$prefix" --user-names "$mdb_app" "$mdb_iam" \
    --tags "$tags" >/dev/null
wait_for_status "MemoryDB ACL $prefix" active aws memorydb describe-acls --acl-name "$prefix" \
    --query 'ACLs[0].Status' --output text
aws memorydb create-subnet-group --subnet-group-name "$prefix" --subnet-ids "${subnets[@]}" \
    --tags "$tags" >/dev/null
mdb_create() {  # NAME [extra arguments]
    aws memorydb create-cluster --cluster-name "$1" --node-type db.t4g.small --engine valkey \
        --acl-name "$prefix" --num-shards 1 --num-replicas-per-shard 0 \
        --subnet-group-name "$prefix" --security-group-ids "$sg" --tls-enabled \
        --tags "$tags" "${@:2}" >/dev/null
}
mdb_create "$prefix"
log "MemoryDB cluster requested"

# ── the bucket: the image, the backups, the exports, the step files ─────────
aws s3 mb "s3://$bucket" >/dev/null
aws s3api put-bucket-tagging --bucket "$bucket" \
    --tagging "TagSet=[{Key=kythira:redis-interop,Value=$tag}]"
# Both services export snapshots into it and seed caches from it.
aws s3api put-bucket-policy --bucket "$bucket" --policy "$(cat <<EOF
{"Version": "2012-10-17", "Statement": [{
  "Sid": "SnapshotExportAndSeed", "Effect": "Allow",
  "Principal": {"Service": ["$region.elasticache-snapshot.amazonaws.com",
                            "$region.memorydb-snapshot.amazonaws.com"]},
  "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket", "s3:GetBucketAcl",
             "s3:ListMultipartUploadParts", "s3:ListBucketMultipartUploads"],
  "Resource": ["arn:aws:s3:::$bucket", "arn:aws:s3:::$bucket/*"]}]}
EOF
)"
aws s3 cp --only-show-errors "$image" "s3://$bucket/image.tar.gz"
get_url() { aws s3 presign "s3://$bucket/$1" --expires-in 10800; }
put_url() { python3 "$helpers" presign-put --bucket "$bucket" --key "$1"; }

wait_for_status "$prefix-ec" available aws elasticache describe-replication-groups \
    --replication-group-id "$prefix-ec" --query 'ReplicationGroups[0].Status' --output text ||
    { events; exit 1; }
wait_for_status "$prefix (MemoryDB)" available aws memorydb describe-clusters \
    --cluster-name "$prefix" --query 'Clusters[0].Status' --output text || { events; exit 1; }
read -r ec_host ec_port <<<"$(aws elasticache describe-replication-groups \
    --replication-group-id "$prefix-ec" \
    --query 'ReplicationGroups[0].NodeGroups[0].PrimaryEndpoint.[Address,Port]' --output text)"
read -r mdb_host mdb_port mdb_version <<<"$(aws memorydb describe-clusters \
    --cluster-name "$prefix" \
    --query 'Clusters[0].[ClusterEndpoint.Address,ClusterEndpoint.Port,EngineVersion]' \
    --output text)"
log "ElastiCache $ec_host:$ec_port, MemoryDB Valkey $mdb_version $mdb_host:$mdb_port"

# ── the runner ──────────────────────────────────────────────────────────────
steps="backups in_ec in_mdb out_ec out_mdb restored"
userdata=$(mktemp)
{
    echo '#!/bin/bash'
    echo "IMAGE_URL='$(get_url image.tar.gz)'"
    echo "RESULTS_URL='$(put_url results.tar.gz)'"
    echo "EXPORT_EC_URL='$(put_url kythira-ec.rdb)'"
    echo "EXPORT_MDB_URL='$(put_url kythira-mdb.rdb)'"
    for s in $steps; do
        echo "GET_$s='$(get_url "steps/$s.env")'"
        echo "READY_$s='$(put_url "ready/$s")'"
    done
    echo "PASSWORD='$password'"
    echo "EC_HOST='$ec_host' EC_PORT='$ec_port' EC_APP_USER=app EC_IAM_USER='$ec_iam'"
    echo "MDB_HOST='$mdb_host' MDB_PORT='$mdb_port' MDB_APP_USER='$mdb_app'"
    echo "MDB_IAM_USER='$mdb_iam'"
    tail -n +2 "$here/runner-job.sh"
} >"$userdata"
ami=$(aws ssm get-parameter \
    --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 \
    --query Parameter.Value --output text)
instance=$(aws ec2 run-instances --image-id "$ami" --instance-type t3.medium \
    --subnet-id "$runner_subnet" --security-group-ids "$sg" --associate-public-ip-address \
    --instance-initiated-shutdown-behavior terminate \
    --metadata-options HttpTokens=required \
    --user-data "file://$userdata" \
    --tag-specifications "ResourceType=instance,Tags=[{$tags},{Key=Name,Value=$prefix}]" \
    --query 'Instances[0].InstanceId' --output text)
rm -f "$userdata"
log "runner $instance launched"
deadline=$(($(date +%s) + runner_minutes * 60))

# Waits for the runner to reach a step (or for the results, if it gave
# up first); 1 when it sent results instead.
wait_ready() {
    log "waiting for the runner to reach $1"
    until aws s3api head-object --bucket "$bucket" --key "ready/$1" >/dev/null 2>&1; do
        aws s3api head-object --bucket "$bucket" --key results.tar.gz >/dev/null 2>&1 &&
            return 1
        if [ "$(date +%s)" -gt "$deadline" ]; then
            aws ec2 get-console-output --instance-id "$instance" --latest --output text \
                >"$out/runner-console.txt" 2>&1 || true
            echo "::error::the runner never reached $1 in $runner_minutes minutes"
            exit 1
        fi
        sleep 15
    done
}
token() {  # ec|mdb: the IAM user's auth token, good for 15 minutes
    case $1 in
        ec) python3 "$helpers" iam-token --cache "$prefix-ec" --user "$ec_iam" --region "$region" ;;
        mdb) python3 "$helpers" iam-token --service memorydb --cache "$prefix" --user "$mdb_iam" \
            --region "$region" ;;
    esac
}
serve() {  # step, then the settings file's lines
    local f
    f=$(mktemp)
    printf '%s\n' "${@:2}" >"$f"
    aws s3 cp --only-show-errors "$f" "s3://$bucket/steps/$1.env"
    rm -f "$f"
}
# Presigned GETs of every object under a prefix, space-separated.
presign_all() {
    local keys
    keys=$(aws s3api list-objects-v2 --bucket "$bucket" --prefix "$1" \
        --query 'Contents[].Key' --output text)
    for k in $keys; do
        [ "$k" = None ] || printf '%s ' "$(get_url "$k")"
    done
}
wait_objects() {  # prefix, description
    for _ in $(seq 1 90); do
        [ -n "$(aws s3api list-objects-v2 --bucket "$bucket" --prefix "$1" \
            --query 'Contents[].Key' --output text | sed 's/None//')" ] && return 0
        sleep 20
    done
    echo "::error::$2 never reached the bucket"
    events
    return 1
}

serve_all() {
    # backups: the runner has seeded both sources.
    wait_ready backups || return 0
    local ec_cluster
    ec_cluster=$(aws elasticache describe-replication-groups --replication-group-id "$prefix-ec" \
        --query 'ReplicationGroups[0].MemberClusters[0]' --output text)
    aws elasticache create-snapshot --cache-cluster-id "$ec_cluster" \
        --snapshot-name "$prefix-ec-snap" --tags "$tags" >/dev/null
    aws memorydb create-snapshot --cluster-name "$prefix" --snapshot-name "$prefix-mdb-snap" \
        --tags "$tags" >/dev/null
    wait_for_status "snapshot $prefix-ec-snap" available aws elasticache describe-snapshots \
        --snapshot-name "$prefix-ec-snap" --query 'Snapshots[0].SnapshotStatus' --output text
    wait_for_status "snapshot $prefix-mdb-snap" available aws memorydb describe-snapshots \
        --snapshot-name "$prefix-mdb-snap" --query 'Snapshots[0].Status' --output text
    aws elasticache copy-snapshot --source-snapshot-name "$prefix-ec-snap" \
        --target-snapshot-name "$prefix-ec-export" --target-bucket "$bucket" >/dev/null
    aws memorydb copy-snapshot --source-snapshot-name "$prefix-mdb-snap" \
        --target-snapshot-name "$prefix-mdb-export" --target-bucket "$bucket" >/dev/null
    wait_objects "$prefix-ec-export" "the ElastiCache backup"
    wait_objects "$prefix-mdb-export" "the MemoryDB backup"
    aws s3 ls "s3://$bucket/$prefix-" | tee "$out/backups.txt"
    serve backups "BACKUPS_EC='$(presign_all "$prefix-ec-export")'" \
        "BACKUPS_MDB='$(presign_all "$prefix-mdb-export")'"

    for s in in_ec in_mdb out_ec out_mdb; do
        wait_ready "$s" || return 0
        serve "$s" "TOKEN='$(token "${s#*_}")'"
    done

    # restored: the runner has uploaded its exports.
    wait_ready restored || return 0
    local ec_restored="" mdb_restored=""
    if aws s3api head-object --bucket "$bucket" --key kythira-ec.rdb >/dev/null 2>&1; then
        ec_create "$prefix-ecr" --snapshot-arns "arn:aws:s3:::$bucket/kythira-ec.rdb"
        ec_restored=1
    fi
    if aws s3api head-object --bucket "$bucket" --key kythira-mdb.rdb >/dev/null 2>&1; then
        mdb_create "$prefix-r" --snapshot-arns "arn:aws:s3:::$bucket/kythira-mdb.rdb"
        mdb_restored=1
    fi
    local lines=()
    if [ -n "$ec_restored" ] && wait_for_status "$prefix-ecr" available \
        aws elasticache describe-replication-groups --replication-group-id "$prefix-ecr" \
        --query 'ReplicationGroups[0].Status' --output text; then
        read -r host port <<<"$(aws elasticache describe-replication-groups \
            --replication-group-id "$prefix-ecr" \
            --query 'ReplicationGroups[0].NodeGroups[0].PrimaryEndpoint.[Address,Port]' \
            --output text)"
        lines+=("RESTORED_EC_HOST='$host'" "RESTORED_EC_PORT='$port'")
    else
        echo "ElastiCache did not load Kythira's RDB 10 export" >>"$out/run-failures.txt"
    fi
    if [ -n "$mdb_restored" ] && wait_for_status "$prefix-r (MemoryDB)" available \
        aws memorydb describe-clusters --cluster-name "$prefix-r" \
        --query 'Clusters[0].Status' --output text; then
        read -r host port <<<"$(aws memorydb describe-clusters --cluster-name "$prefix-r" \
            --query 'Clusters[0].ClusterEndpoint.[Address,Port]' --output text)"
        lines+=("RESTORED_MDB_HOST='$host'" "RESTORED_MDB_PORT='$port'")
    else
        echo "MemoryDB did not load Kythira's RDB 11 export" >>"$out/run-failures.txt"
    fi
    events >"$out/events.txt"
    serve restored "${lines[@]}" "TOKEN=''"
}
serve_all

until aws s3api head-object --bucket "$bucket" --key results.tar.gz >/dev/null 2>&1; do
    if [ "$(date +%s)" -gt "$deadline" ]; then
        aws ec2 get-console-output --instance-id "$instance" --latest --output text \
            >"$out/runner-console.txt" 2>&1 || true
        echo "::error::the runner sent no results in $runner_minutes minutes"
        exit 1
    fi
    sleep 15
done
aws s3 cp --only-show-errors "s3://$bucket/results.tar.gz" "$out/results.tar.gz"
tar xzf "$out/results.tar.gz" -C "$out"
# The runner's failures.txt came with the results; add this side's.
[ -s "$out/run-failures.txt" ] && cat "$out/run-failures.txt" >>"$out/failures.txt"
log "results in $out"

# ── report ──────────────────────────────────────────────────────────────────
{
    echo "# Redis migration interop run $tag"
    echo
    echo "Sources: ElastiCache Redis OSS 7.1 (cluster mode off), MemoryDB Valkey $mdb_version."
    echo
    echo "| step | result |"
    echo "|---|---|"
    for f in "$out"/import-*.txt "$out"/copy-*.txt "$out"/verify-*.txt "$out"/export-*.txt; do
        [ -e "$f" ] || continue
        echo "| $(basename "$f" .txt) | $(grep -E '^(exit|keys-|differences|diff\.|functions-|bytes-)' "$f" |
            tr '\n' ' ' | sed 's/|/\\|/g') |"
    done
    echo
    [ -s "$out/functions.txt" ] && { echo "## Functions"; sed 's/^/- /' "$out/functions.txt"; echo; }
    [ -s "$out/failures.txt" ] && { echo "## Failures"; sed 's/^/- /' "$out/failures.txt"; echo; }
} >"$out/report.md"
cat "$out/report.md"
[ -s "$out/failures.txt" ] && exit 1
exit 0

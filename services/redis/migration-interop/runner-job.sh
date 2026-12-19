#!/bin/bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# The migration bundle's job on its runner instance inside the VPC
# (run.sh launches the instance with this script and its settings as user
# data; ElastiCache and MemoryDB answer only inside their VPC). It holds
# no AWS credentials: run.sh hands it each phase's settings (fresh IAM
# auth tokens, presigned URLs of the backups, the restored caches) as a
# file it fetches from a presigned URL, and the runner says where it is
# by uploading markers to presigned URLs. The two sources are an
# ElastiCache Redis OSS 7.1 cache (cluster mode off, so it has 16
# databases) and a MemoryDB Valkey cluster; Kythira is one node in a
# container on this instance. Keys are ec:* and mdb:* by source.
#
#   1  seed both sources (every type, deadlines, a second database on
#      ElastiCache, a function library)
#   2  (run.sh snapshots both and exports the snapshots to S3) import
#      each backup into Kythira with the tool and verify it against its
#      source; empty Kythira again
#   3  bulk copy each source into Kythira while a writer changes the
#      source, as the cache's IAM user; stop the writer, copy again to
#      catch up, verify in full
#   4  bulk copy Kythira back to each source while a writer changes
#      Kythira; catch up; verify in full
#   5  export Kythira's ec:* keys as RDB 10 and mdb:* as RDB 11 (what
#      ElastiCache Redis OSS 7.1 and MemoryDB Valkey 7.3 load) and upload
#      them
#   6  (run.sh seeds a new ElastiCache cache and MemoryDB cluster from
#      them) verify each restored cache against Kythira, and that the
#      function library came along
#
# then uploads /out as one tarball and powers off (the instance
# terminates on shutdown). A failed step is a line in /out/failures.txt;
# later steps still run where they can.
#
# Settings, written above this script by run.sh:
#   IMAGE_URL     presigned GET of the bundle image (docker save, gzip)
#   RESULTS_URL   presigned PUT for results.tar.gz
#   GET_<step> READY_<step>  for each step that needs settings from
#                 run.sh (backups, in_ec, in_mdb, out_ec, out_mdb,
#                 restored): a presigned PUT of the marker saying the
#                 runner has reached it, and a presigned GET of the
#                 settings run.sh then writes (404 until it does), so each
#                 IAM token is made just before it is used
#   EXPORT_EC_URL EXPORT_MDB_URL  presigned PUTs of the exports
#   PASSWORD      the app users' password
#   EC_HOST EC_PORT MDB_HOST MDB_PORT  the two sources
#   EC_APP_USER MDB_APP_USER  the password users' names
#   EC_IAM_USER MDB_IAM_USER  the IAM users (their tokens come per phase)
# Each step's settings set TOKEN (the IAM user's auth token, made by
# run.sh, good for 15 minutes to connect); `backups` sets BACKUPS_EC and
# BACKUPS_MDB (space-separated presigned GETs) and `restored` sets
# RESTORED_EC_HOST, RESTORED_EC_PORT, RESTORED_MDB_HOST and
# RESTORED_MDB_PORT.

# Endpoints are kept as "address OPTION value ..." strings and expanded
# unquoted on purpose, so each becomes the tool's separate arguments.
# shellcheck disable=SC2046,SC2086

set -u
mkdir -p /out /work
exec > >(tee /out/runner.log) 2>&1

upload() {
    docker logs kyt >/out/kythira.log 2>&1
    tar czf /tmp/results.tar.gz -C /out .
    curl -fsS --retry 5 -X PUT --upload-file /tmp/results.tar.gz "$RESULTS_URL" ||
        echo "upload failed"
}
trap 'upload; shutdown -h now' EXIT

log() { echo "[$(date -u +%H:%M:%S)] $*"; }
fail() {
    log "FAILED: $*"
    echo "$*" >>/out/failures.txt
}

dnf install -y docker
systemctl start docker
curl -fsS --retry 5 "$IMAGE_URL" | gunzip | docker load
docker network create mig >/dev/null

image=kythira-redis-migration:interop
export KYTHIRA_MIGRATE_APP="$PASSWORD" KYTHIRA_MIGRATE_KYT=ops-secret

# A command in the image; KYTHIRA_MIGRATE_* pass through.
in_image() {
    docker run --rm -i --network mig -v /work:/work -w /work \
        -e KYTHIRA_MIGRATE_APP -e KYTHIRA_MIGRATE_KYT -e KYTHIRA_MIGRATE_TOKEN \
        --entrypoint "$1" "$image" "${@:2}"
}
# redis-cli against a source: name (ec|mdb), then the command.
src_cli() {
    local host port user
    case $1 in
        ec) host=$EC_HOST port=$EC_PORT user=$EC_APP_USER ;;
        mdb) host=$MDB_HOST port=$MDB_PORT user=$MDB_APP_USER ;;
    esac
    in_image redis-cli --tls -h "$host" -p "$port" --user "$user" --pass "$PASSWORD" \
        --no-auth-warning "${@:2}"
}
src_cli_ec() { src_cli ec "$@"; }
src_cli_mdb() { src_cli mdb "$@"; }
kyt_cli() { in_image redis-cli -h kyt -p 6379 --user ops --pass ops-secret --no-auth-warning "$@"; }

# The tool: a step name, then its arguments. Output in /out/<step>.txt,
# a non-zero exit is a failure.
tool() {
    local step=$1
    shift
    log "tool $step: $*"
    in_image kythira-redis-migrate "$@" >"/out/$step.txt" 2>&1
    local rc=$?
    echo "exit $rc" >>"/out/$step.txt"
    tail -5 "/out/$step.txt"
    [ "$rc" = 0 ] || fail "$step exited $rc"
}
# A source endpoint as the tool names it: as the app user, or (iam) as the
# IAM user with the phase's token.
source_ep() {  # name [iam]
    local host port iam app
    case $1 in
        ec) host=$EC_HOST port=$EC_PORT iam=$EC_IAM_USER app=$EC_APP_USER ;;
        mdb) host=$MDB_HOST port=$MDB_PORT iam=$MDB_IAM_USER app=$MDB_APP_USER ;;
    esac
    if [ "${2:-}" = iam ]; then
        echo "rediss://$iam@$host:$port PASSWORD-ENV KYTHIRA_MIGRATE_TOKEN"
    else
        echo "rediss://$app@$host:$port PASSWORD-ENV KYTHIRA_MIGRATE_APP"
    fi
}
kyt_ep="kyt:6379 USER ops PASSWORD-ENV KYTHIRA_MIGRATE_KYT"

wait_step() {  # name: say the runner is there, fetch the settings, source them
    local ready="READY_$1" get="GET_$1" deadline=$(($(date +%s) + 7200))
    curl -fsS --retry 5 -X PUT --data-binary "$(date -u +%s)" "${!ready}" >/dev/null ||
        fail "marker $1 not sent"
    log "waiting for settings of $1"
    until curl -fsS "${!get}" -o "/work/$1.env" 2>/dev/null; do
        [ "$(date +%s)" -gt "$deadline" ] && { fail "settings of $1 never came"; exit 1; }
        sleep 10
    done
    # shellcheck disable=SC1090
    . "/work/$1.env"
    export KYTHIRA_MIGRATE_TOKEN="${TOKEN:-}"
    log "step $1"
}

# A writer: name, cli function name, key prefix. Runs until /work/stop-<name>.
writes() {  # prefix, first index: a hundred rounds of writes
    for i in $(seq "$2" $(($2 + 99))); do
        echo "SET $1:w:$i v$i"
        echo "INCR $1:counter"
        echo "HSET $1:h:$((i % 200)) wf $i"
        echo "RPUSH $1:l:$((i % 200)) w$i"
    done
}
start_writer() {
    rm -f "/work/stop-$1"
    (
        i=0
        until [ -e "/work/stop-$1" ]; do
            writes "$3" "$i" | "$2" --pipe >/dev/null 2>&1
            i=$((i + 100))
        done
        echo "$i" >"/work/writes-$1"
    ) &
}
stop_writer() {
    touch "/work/stop-$1"
    wait
    log "writer $1 wrote $(cat "/work/writes-$1" 2>/dev/null || echo '?') rounds of four writes"
}

# ── Kythira: one node, typed values, the catalog and functions ──────────────
docker run -d --name kyt --network mig --hostname kyt \
    -e KYTHIRA_NODE_ID=1 -e KYTHIRA_PEERS=1=http://kyt:7000 \
    -e KYTHIRA_REDIS_PEER_GATEWAYS=1=kyt:6379 -e KYTHIRA_RAFT_PORT=7000 \
    -e KYTHIRA_ALLOW_PLAINTEXT_RAFT=true -e KYTHIRA_REDIS_ALLOW_PLAINTEXT_FORWARDING=true \
    -e KYTHIRA_REDIS_INTERNAL_SECRET=migration-interop \
    -e KYTHIRA_REDIS_LISTEN=0.0.0.0:6379 -e KYTHIRA_REDIS_ACL_FILE=/etc/kythira/acl.txt \
    -e KYTHIRA_CACHE_PERSISTENCE=memory -e KYTHIRA_REDIS_IMMUTABLE_VALUES=false \
    -e KYTHIRA_REDIS_TRANSACTIONS=on "$image" >/dev/null
for _ in $(seq 1 60); do
    [ "$(kyt_cli PING 2>/dev/null)" = PONG ] && break
    sleep 2
done
for level in 3 4 5; do
    [ "$(kyt_cli KYTHIRA.FORMAT UPGRADE "$level")" = OK ] || fail "KYTHIRA.FORMAT UPGRADE $level"
done

# ── 1: seed ─────────────────────────────────────────────────────────────────
cat >/work/library.lua <<'LUA'
#!lua name=kytmig
redis.register_function('kytmig_echo', function(keys, args) return args[1] end)
LUA
seed() {  # name
    local p=$1
    {
        for i in $(seq 0 1999); do
            if [ $((i % 5)) = 0 ]; then
                echo "SET $p:s:$i value-$i PX 21600000"
            else
                echo "SET $p:s:$i value-$i"
            fi
        done
        for i in $(seq 0 199); do
            echo "HSET $p:h:$i a $i b x$i c y$i"
            echo "RPUSH $p:l:$i one two three $i"
            echo "SADD $p:set:$i m1 m2 m3 $i"
            echo "ZADD $p:z:$i 1 one 2 two $i n$i"
        done
        echo "PEXPIRE $p:h:7 21600000"
        printf 'HSET %s:big' "$p"
        for f in $(seq 0 599); do printf ' f%d %d' "$f" "$f"; done
        echo
    } | src_cli "$p" --pipe >"/out/seed-$p.txt" 2>&1 || fail "seeding $p"
    src_cli "$p" -x FUNCTION LOAD REPLACE </work/library.lua >>"/out/seed-$p.txt" 2>&1 ||
        fail "loading the library into $p"
}
seed ec
seed mdb
# A second database: the import takes DB 0 only, since Kythira holds one.
for i in $(seq 0 9); do echo "SET ec:db1:$i x"; done |
    src_cli ec -n 1 --pipe >>/out/seed-ec.txt 2>&1 || fail "seeding ec db 1"
for p in ec mdb; do log "$p: $(src_cli "$p" DBSIZE) keys"; done

# ── 2: the services' backups into Kythira ───────────────────────────────────
wait_step backups
for p in ec mdb; do
    var="BACKUPS_${p^^}"
    n=0
    for url in ${!var}; do
        curl -fsS --retry 5 "$url" -o "/work/$p-backup-$n.rdb" || fail "downloading a $p backup"
        tool "import-$p-$n" import "$p-backup-$n.rdb" TO $kyt_ep DB 0
        n=$((n + 1))
    done
    [ "$n" -gt 0 ] || fail "no $p backup"
    tool "verify-backup-$p" verify FROM $(source_ep "$p") TO $kyt_ep MATCH "$p:*" FULL
done
[ "$(kyt_cli EXISTS ec:db1:0)" = 0 ] || fail "database 1's keys reached Kythira's database 0"
kyt_cli FUNCTION LIST >/out/functions-after-import.txt 2>&1
kyt_cli FLUSHALL >/dev/null || fail "FLUSHALL on Kythira"

# ── 3: bulk copy in, under writes, as the IAM user ──────────────────────────
for p in ec mdb; do
    wait_step "in_$p"
    start_writer "$p" "src_cli_$p" "$p"
    tool "copy-in-$p" copy FROM $(source_ep "$p" iam) TO $kyt_ep MATCH "$p:*"
    stop_writer "$p"
    tool "copy-in-$p-catch-up" copy FROM $(source_ep "$p" iam) TO $kyt_ep MATCH "$p:*" \
        ON-CONFLICT replace
    tool "verify-in-$p" verify FROM $(source_ep "$p" iam) TO $kyt_ep MATCH "$p:*" FULL
done

# ── 4: bulk copy back out, under writes on Kythira ──────────────────────────
for p in ec mdb; do
    wait_step "out_$p"
    start_writer "kyt-$p" kyt_cli "$p:back"
    tool "copy-out-$p" copy FROM $kyt_ep TO $(source_ep "$p" iam) MATCH "$p:*" \
        ON-CONFLICT replace
    stop_writer "kyt-$p"
    tool "copy-out-$p-catch-up" copy FROM $kyt_ep TO $(source_ep "$p" iam) MATCH "$p:*" \
        ON-CONFLICT replace
    tool "verify-out-$p" verify FROM $kyt_ep TO $(source_ep "$p" iam) MATCH "$p:*" FULL
done

# ── 5: export Kythira for the services to load ──────────────────────────────
tool export-ec export kythira-ec.rdb FROM $kyt_ep MATCH 'ec:*' VERSION 10
tool export-mdb export kythira-mdb.rdb FROM $kyt_ep MATCH 'mdb:*' VERSION 11
curl -fsS --retry 5 -X PUT --upload-file /work/kythira-ec.rdb "$EXPORT_EC_URL" ||
    fail "uploading the ElastiCache export"
curl -fsS --retry 5 -X PUT --upload-file /work/kythira-mdb.rdb "$EXPORT_MDB_URL" ||
    fail "uploading the MemoryDB export"

# ── 6: the restored caches against Kythira ──────────────────────────────────
wait_step restored
for p in ec mdb; do
    host_var="RESTORED_${p^^}_HOST" port_var="RESTORED_${p^^}_PORT" user_var="${p^^}_APP_USER"
    if [ -z "${!host_var:-}" ]; then
        fail "no restored $p cache"
        continue
    fi
    tool "verify-restored-$p" verify FROM $kyt_ep \
        TO "rediss://${!user_var}@${!host_var}:${!port_var}" PASSWORD-ENV KYTHIRA_MIGRATE_APP \
        MATCH "$p:*" FULL
    answer=$(in_image redis-cli --tls -h "${!host_var}" -p "${!port_var}" --user "${!user_var}" \
        --pass "$PASSWORD" --no-auth-warning FCALL kytmig_echo 0 carried 2>&1)
    echo "FCALL kytmig_echo on restored $p: $answer" | tee -a /out/functions.txt
    [ "$answer" = carried ] || fail "the function library did not reach the restored $p cache"
done
log "done"

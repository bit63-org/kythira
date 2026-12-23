#!/bin/sh
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Compile a Maven project and write its runtime classpath to
# target/cp.txt (`mvn compile dependency:build-classpath`), riding out
# Maven Central's rate limit.
#
# Usage: maven-resolve-classpath.sh <project-dir>
#
# Central answers bursts of downloads with HTTP 429, and GitHub-hosted
# runners share addresses, so a run that loses that race fails before
# anything starts ("Non-resolvable import POM ... software.amazon.awssdk:
# bom ... (absent) ... HTTP Status: 429", S3 clients job on #1281,
# 2026-12-23). This is the same scheme the DynamoDB evidence clients use
# (services/dynamodb/tools/evidence/clients/run_java.sh):
#
# - The resolver's own per-request retry, 8 tries from a 10 s wait (it
#   treats 429 and 503 as retryable), on one download thread, since
#   parallel downloads are what trip the limit.
# - Around that, the whole resolve up to 4 times, 30 s, 60 s then 120 s
#   apart. Later attempts pass -U, because the resolver records a failed
#   download in the local repository and would otherwise answer
#   "(absent)" from that record without asking again.
# - Odd attempts go through Google's Maven Central mirror
#   (maven-central.storage-download.googleapis.com, same artifacts and
#   checksums), even ones to Central itself, so one rate-limited host
#   cannot fail every attempt.

set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: $0 <project-dir>" >&2
    exit 2
fi
cd "$1"

mirror_settings="$(mktemp)"
trap 'rm -f "${mirror_settings}"' EXIT
cat > "${mirror_settings}" <<'XML'
<settings>
  <mirrors>
    <mirror>
      <id>google-maven-central</id>
      <mirrorOf>central</mirrorOf>
      <url>https://maven-central.storage-download.googleapis.com/maven2</url>
    </mirror>
  </mirrors>
</settings>
XML

attempts=4
delay=30
attempt=1
update=""
while :; do
    settings=""
    if [ $((attempt % 2)) -eq 1 ]; then
        settings="-s ${mirror_settings}"
    fi
    status=0
    # shellcheck disable=SC2086 # $update and $settings are empty or flags
    mvn -q -B ${update} ${settings} \
        -Daether.connector.http.retryHandler.count=8 \
        -Daether.connector.http.retryHandler.interval=10000 \
        -Daether.connector.basic.threads=1 \
        compile dependency:build-classpath -Dmdep.outputFile=target/cp.txt \
        || status=$?
    [ "${status}" -eq 0 ] && exit 0
    if [ "${attempt}" -ge "${attempts}" ]; then
        echo "maven-resolve-classpath.sh: $1 failed ${attempts} times, giving up" >&2
        exit "${status}"
    fi
    echo "maven-resolve-classpath.sh: $1 failed (attempt ${attempt} of ${attempts}," \
        "exit ${status}); retrying in ${delay}s" >&2
    sleep "${delay}"
    attempt=$((attempt + 1))
    delay=$((delay * 2))
    update="-U"
done

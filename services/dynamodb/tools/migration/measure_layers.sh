#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# What each layer apart costs (.kiro/specs/dynamodb-independent-layers/
# task 9's measurement row): the migration scenario's cluster (compose.yml)
# walked through five layouts, measuring the same client load at each with
# `migration_driver.py measure` (THREADS clients for SECONDS, each putting
# an item and reading it back strongly consistent):
#
#   co-located         clients on ddb-2, every role on ddb-1..ddb-3
#   gateway apart      clients on ddb-gw over ddb-2 and ddb-3
#   front end apart    clients on ddb-gw over ddb-fe over ddb-2 and ddb-3
#   change logs apart  clients on ddb-2, every voter's change log moved to
#                      a volume on a segment node (ddb-seg-1..3)
#   all apart          clients on ddb-gw over ddb-fe, change logs on volumes
#
# Every container shares one host, so the numbers show what each extra hop
# and each remote change log costs relative to co-located, not what a
# cluster on separate machines would do. OUT_DIR/measure.jsonl gets one
# line per layout and OUT_DIR/measure.md a table of them.
#
# Usage:
#   measure_layers.sh OUT_DIR
#
# Honors KYTHIRA_CONTAINER_RUNTIME, KYTHIRA_COMPOSE_COMMAND and
# KYTHIRA_DYNAMODB_GATEWAY as run_migration.sh does; THREADS (default 8)
# and SECONDS_EACH (default 20) size the load.

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "${here}/../../../.." && pwd)"
out="$(mkdir -p "${1:?usage: measure_layers.sh OUT_DIR}" && cd "$1" && pwd)"
gateway="${KYTHIRA_DYNAMODB_GATEWAY:-${root}/build/dynamodb_gateway_node}"
if [ ! -x "${gateway}" ]; then
    echo "no dynamodb_gateway_node at ${gateway}; set KYTHIRA_DYNAMODB_GATEWAY" >&2
    exit 2
fi
threads="${THREADS:-8}"
seconds="${SECONDS_EACH:-20}"
rm -f "${out}/measure.jsonl" "${out}/measure.md"

runtime="${KYTHIRA_CONTAINER_RUNTIME:-docker}"
read -r -a compose <<< "${KYTHIRA_COMPOSE_COMMAND:-${runtime} compose}"
image_dir="${root}/services/dynamodb/docker/dynamodb_gateway_node"
mkdir -p "${image_dir}/dist"
cp "${gateway}" "${image_dir}/dist/dynamodb_gateway_node"
"${runtime}" build -t kythira-dynamodb-node:dev "${image_dir}"

export MIGRATION_OUT="${out}"
export GW_FRONT_ENDS=ddb-2:8000,ddb-3:8000
nodes=(ddb-1 ddb-2 ddb-3 ddb-seg-1 ddb-seg-2 ddb-seg-3 ddb-fe ddb-gw)
cd "${here}"
trap '"${compose[@]}" logs --no-color "${nodes[@]}" > "${out}/nodes.log" 2>&1 || true;
      "${compose[@]}" down -v --remove-orphans > /dev/null 2>&1 || true' EXIT

driver() { "${compose[@]}" exec -T driver python3 /tools/migration_driver.py "$@"; }
serving() {
    local node
    for node in "$@"; do
        if [ -z "$("${compose[@]}" ps -q --status running "${node}")" ] ||
            ! driver listening "${node}:8000" > /dev/null; then
            echo "FAIL ${node} is not serving" >&2
            "${compose[@]}" logs --no-color --tail 20 "${node}" >&2 || true
            exit 1
        fi
    done
}
up() {
    "${compose[@]}" up -d --no-deps --force-recreate "$@"
    serving "$@"
}
# One layout's row, after a short warm-up the row does not count.
measure() {
    local label="$1" node="$2"
    "${compose[@]}" exec -T -e "ENDPOINT=http://${node}:8000" driver \
        python3 /tools/migration_driver.py measure warm-up --threads "${threads}" \
        --seconds 3 > /dev/null
    "${compose[@]}" exec -T -e "ENDPOINT=http://${node}:8000" driver \
        python3 /tools/migration_driver.py measure "${label}" --threads "${threads}" \
        --seconds "${seconds}" | tee -a "${out}/measure.jsonl"
}

"${compose[@]}" up -d --no-deps ddb-1 ddb-2 ddb-3 ddb-seg-1 ddb-seg-2 ddb-seg-3 driver
for _ in $(seq 1 180); do
    if "${compose[@]}" exec -T driver python3 -c "import boto3" > /dev/null 2>&1; then
        break
    fi
    sleep 1
done
serving ddb-1 ddb-2 ddb-3 ddb-seg-1 ddb-seg-2 ddb-seg-3
"${compose[@]}" exec -T -e ENDPOINT=http://ddb-2:8000 driver \
    python3 /tools/migration_driver.py wait --seconds 180
"${compose[@]}" exec -T -e ENDPOINT=http://ddb-2:8000 driver \
    python3 /tools/migration_driver.py setup

measure "co-located" ddb-2
up ddb-gw
measure "gateway apart" ddb-gw
up ddb-fe
GW_FRONT_ENDS=ddb-fe:8000 up ddb-gw
measure "front end apart" ddb-gw
for n in 1 2 3; do
    driver store-move "ddb-${n}:8000" "{\"to\":\"volume\",\"segment_node\":\"2${n}\"}"
done
measure "change logs apart" ddb-2
measure "all apart" ddb-gw

python3 - "${out}/measure.jsonl" > "${out}/measure.md" <<'EOF'
import json, sys
rows = [json.loads(line) for line in open(sys.argv[1])]
print("| Layout | PutItem ops/s | p50 / p90 / p99 ms | GetItem ops/s | p50 / p90 / p99 ms |")
print("|---|---|---|---|---|")
for r in rows:
    cells = [r["label"]]
    for op in ("put", "get"):
        m = r[op]
        cells += ["%.0f" % m["ops_per_s"],
                  "%s / %s / %s" % (m["p50_ms"], m["p90_ms"], m["p99_ms"])]
    print("| " + " | ".join(cells) + " |")
EOF
cat "${out}/measure.md"

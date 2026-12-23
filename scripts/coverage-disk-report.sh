#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# scripts/coverage-disk-report.sh BUILD_DIR
#
# Prints where a coverage build directory's disk goes: object files, static
# archives, executables, profiles, and everything else, plus the largest
# executables. ci.yml's Coverage job runs it after the build and after the
# tests. On a self-hosted runner `df` reports the whole shared host disk, so
# these per-kind totals are the only numbers that belong to the job itself.
# When GITHUB_STEP_SUMMARY is set the table is appended to the job summary.
#
# Always exits 0: it is a report, and a report must never fail the job.

set -u

dir="${1:?usage: $0 BUILD_DIR}"

df -h / "$dir" 2>/dev/null || true
if [ ! -d "$dir" ]; then
    echo "$dir does not exist"
    exit 0
fi

# One walk of the tree: kind, size in bytes, path. The first test that
# matches wins, so a profile or object is never counted as an executable.
report=$(find "$dir" -type f \( \
        \( -name '*.profraw' -printf 'profiles %s %p\n' \) -o \
        \( -name '*.o' -printf 'objects %s %p\n' \) -o \
        \( -name '*.a' -printf 'archives %s %p\n' \) -o \
        \( -executable -printf 'executables %s %p\n' \) -o \
        -printf 'other %s %p\n' \) 2>/dev/null)

table=$(printf '%s\n' "$report" | awk '
    NF >= 3 { n[$1]++; b[$1] += $2; total += $2 }
    END {
        printf "| kind | files | GiB |\n|---|---:|---:|\n"
        split("objects archives executables profiles other", order, " ")
        for (i = 1; i <= 5; i++) {
            k = order[i]
            printf "| %s | %d | %.1f |\n", k, n[k], b[k] / 2^30
        }
        printf "| **total** | | **%.1f** |\n", total / 2^30
    }')

largest=$(printf '%s\n' "$report" | awk '$1 == "executables"' | sort -k2,2nr | head -10 |
    awk '{ printf "%8.0f MiB  %s\n", $2 / 2^20, $3 }')

echo
echo "$table"
echo
echo "Largest executables:"
echo "$largest"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
        echo "### Disk use of $dir"
        echo
        echo "$table"
        echo
        echo "<details><summary>Largest executables</summary>"
        echo
        echo '```'
        echo "$largest"
        echo '```'
        echo "</details>"
    } >> "$GITHUB_STEP_SUMMARY"
fi
exit 0

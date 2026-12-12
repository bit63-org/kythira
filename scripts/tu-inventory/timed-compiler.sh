#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Compiler wrapper for the translation-unit inventory
# (.kiro/specs/heavy-translation-unit-split/ task 1,
# .kiro/specs/shared-raft-instantiations/ task 1). Throwaway: it lives on the
# measurement branch only.
#
# Usage: timed-compiler.sh REAL_COMPILER LOG_FILE [compiler args...]
#
# Runs the real compiler under /usr/bin/time and appends one tab-separated
# line per compile to LOG_FILE:
#   object  elapsed_s  user_s  sys_s  max_rss_kib  exit_status
# Per-process peak RSS is exact, unlike a sampler that sees only the largest
# live compiler, so the build can keep its normal -j. Lines are well under
# PIPE_BUF and the file is opened O_APPEND, so parallel compiles do not
# interleave. Calls without -o (CMake's compiler probes) are not logged.
#
# For clang, -ftime-trace is added here rather than in CMAKE_CXX_FLAGS so the
# configured flags stay byte-identical to CI's. The trace lands beside the
# object as <object without .o>.json.
set -u

real=$1
log=$2
shift 2

out=
prev=
for arg in "$@"; do
    if [ "$prev" = "-o" ]; then
        out=$arg
    fi
    prev=$arg
done

extra=()
case "${TU_NO_TRACE:+none}$(basename "$real")" in
    clang*)
        if [ -n "$out" ]; then
            extra=(-ftime-trace -ftime-trace-granularity=200)
        fi
        ;;
esac

tmp=$(mktemp)
/usr/bin/time -q -f '%e\t%U\t%S\t%M' -o "$tmp" "$real" "$@" "${extra[@]}"
rc=$?
if [ -n "$out" ]; then
    printf '%s\t%s\t%s\n' "$out" "$(tail -n 1 "$tmp")" "$rc" >> "$log"
fi
rm -f "$tmp"
exit "$rc"

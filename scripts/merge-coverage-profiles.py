#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Merge the Coverage job's .profraw files, coping with crash-corrupted ones.

Usage:
    scripts/merge-coverage-profiles.py --ctest-log FILE --output FILE
        [--profdata llvm-profdata-18] DIR

Every test binary writes one profile, DIR/profiles/<signature>.profraw (the
job sets LLVM_PROFILE_FILE=...%m.profraw). A test process that crashes, for
example on a SIGSEGV that Boost.Test catches before the process exits and
writes its counters from a damaged heap, can leave that file corrupt. Its
later attempts under `ctest --repeat until-pass` find the file unreadable
and leave it as it is. `llvm-profdata merge` then refuses the whole merge
("no profile can be merged") by default, so one crashed-then-rescued test
fails the Coverage job even though every test passed.

This merge reads every profile it can (`--failure-mode=all`) and accepts the
unreadable ones only as far as the ctest log explains them: there may be no
more unreadable profiles than tests that crashed or timed out on some
attempt. Anything beyond that is a real fault (a broken runtime, a full
disk, a wrong file) and fails the merge, as does a merge that reads nothing
or fails for another reason. Each accepted file is reported as a warning
naming the crashed tests, since that binary's coverage is lost for the run;
the coverage floor checked after the merge still catches a drop that large.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

# A ctest result line: first attempts carry an "N/M " prefix, retries do not.
_RESULT = re.compile(r"^ *(?:\d+/\d+ +)?Test +#(\d+): +(\S+?) *\.+.*$")
# Results that mean the process did not exit on its own terms: a signal
# (ctest prints "***Exception: SegFault", "Subprocess aborted", ...) or a
# kill at the timeout. A plain "***Failed" exits normally and writes its
# profile normally, so it does not explain a corrupt one.
_ABNORMAL = re.compile(r"\*\*\*(Exception|Timeout)")
# What llvm-profdata prints for an input it could not read.
_UNREADABLE = re.compile(r"^warning: (.+?): (.+)$")


def abnormal_tests(log: str) -> list[str]:
    """Names of tests with at least one crashed or timed-out attempt."""
    names: dict[str, str] = {}
    for line in log.splitlines():
        m = _RESULT.match(line)
        if m and _ABNORMAL.search(line):
            names.setdefault(m.group(1), m.group(2))
    return list(names.values())


def unreadable_profiles(stderr: str, inputs: list[str]) -> dict[str, str]:
    """Inputs llvm-profdata warned it could not read, with its reason."""
    known = set(inputs)
    found: dict[str, str] = {}
    for line in stderr.splitlines():
        m = _UNREADABLE.match(line)
        if m and m.group(1) in known:
            found[m.group(1)] = m.group(2)
    return found


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("dir", help="directory searched for *.profraw")
    p.add_argument("--ctest-log", required=True, help="the ctest run's captured output")
    p.add_argument("--output", required=True, help="merged .profdata to write")
    p.add_argument("--profdata", default="llvm-profdata-18", help="llvm-profdata to run")
    args = p.parse_args(argv)

    inputs = sorted(str(f) for f in Path(args.dir).rglob("*.profraw"))
    if not inputs:
        print(f"::error::no .profraw files under {args.dir}", flush=True)
        return 1

    # The input list goes in a file: a full run leaves over a thousand.
    list_file = Path(args.output).with_suffix(".inputs")
    list_file.write_text("".join(f"{i}\n" for i in inputs))
    cmd = [
        args.profdata, "merge", "-sparse", "--failure-mode=all",
        f"--input-files={list_file}", "-o", args.output,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    if proc.returncode != 0:
        print(f"::error::llvm-profdata merge failed (exit {proc.returncode})", flush=True)
        return 1

    bad = unreadable_profiles(proc.stderr, inputs)
    print(f"merged {len(inputs) - len(bad)} of {len(inputs)} profiles", flush=True)
    if not bad:
        return 0

    crashed = abnormal_tests(Path(args.ctest_log).read_text(errors="replace"))
    who = ", ".join(crashed) if crashed else "none"
    if len(bad) > len(crashed):
        for f, why in bad.items():
            print(f"::error title=Unreadable coverage profile::{f}: {why}")
        print(
            f"::error::{len(bad)} profile(s) unreadable but only {len(crashed)} test(s) "
            f"crashed or timed out (crashed: {who}); something other than a crash "
            "damaged them",
            flush=True,
        )
        return 1
    for f, why in bad.items():
        print(
            f"::warning title=Coverage profile lost to a crash::{f}: {why}. Left out of "
            f"the merge; tests that crashed or timed out on some attempt: {who}"
        )
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""List the translation units that compiled for longer than the per-TU budget.

.kiro/specs/heavy-translation-unit-split/ Requirement 2: one translation
unit should compile in 120 s or less, so a file that grows past that is
noticed instead of quietly becoming the new tail of the build. This script
reads Ninja's own record of the build, `.ninja_log`, takes every compile
edge (an object or a precompiled header) and prints, as Markdown for the
job summary, those that took longer than the budget.

Only compiles count. With `--sccache-log` (the server log
start-sccache.sh writes when KYTHIRA_SCCACHE_LOG is set, the same log
oci-build-cache/sccache_misses.py reads), an edge is reported only if
sccache did not serve its object from the cache. Without a log every slow
edge is reported; a cache hit takes seconds, so an edge over the budget is
a compile in practice.

Times are wall-clock on a runner that runs several compiles at once, so
they vary with load. That is why this is a report, never a gate: it exits
0 whatever it finds, including a missing or unreadable log, and its one
GitHub annotation is a warning (Requirement 2.3).

The report goes to standard output and, with `--summary` (CI passes
$GITHUB_STEP_SUMMARY), is appended to that file too; the warning
annotation goes to standard output only, where the runner reads it.

Usage:
    report-slow-tus.py [--budget SECONDS] [--sccache-log PATH]
                       [--compile-commands PATH] [--title TEXT]
                       [--summary PATH] NINJA_LOG
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

DEFAULT_BUDGET_S = 120.0
MAX_ROWS = 60

# Edges that run the compiler on one translation unit.
_COMPILE_SUFFIXES = (".o", ".obj", ".pch", ".gch")

# sccache_misses.py's outcomes: every lookup that sent the compile to the
# compiler, forced or not.
_MISS = re.compile(
    r"\] \[([^\]]+)\]: (?:Cache miss|Cache read error|Cache timed out|Cache none|Cache recache)\b"
)


def read_ninja_log(path: Path) -> dict[str, float]:
    """Seconds per output, from the last record of each in `.ninja_log`.

    The log is appended across builds of one directory, so an output can
    appear more than once; the last record is the build just run.
    """
    seconds: dict[str, float] = {}
    for line in path.read_text(errors="replace").splitlines():
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) < 4:
            continue
        try:
            start_ms, end_ms = int(fields[0]), int(fields[1])
        except ValueError:
            continue
        seconds[fields[3]] = (end_ms - start_ms) / 1000.0
    return seconds


def read_missed_objects(path: Path) -> set[str]:
    """File names of the objects sccache compiled rather than served."""
    missed = set()
    for line in path.read_text(errors="replace").splitlines():
        match = _MISS.search(line)
        if match:
            missed.add(match.group(1))
    return missed


def read_sources(path: Path) -> dict[str, str]:
    """Source file per object path, from compile_commands.json."""
    try:
        entries = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    sources = {}
    for entry in entries:
        output, source = entry.get("output"), entry.get("file")
        if output and source:
            sources[output] = source
    return sources


def slow_compiles(
    seconds: dict[str, float], budget: float, missed: set[str] | None
) -> list[tuple[float, str]]:
    rows = []
    for output, took in seconds.items():
        if not output.endswith(_COMPILE_SUFFIXES) or took <= budget:
            continue
        # sccache names an object by its file name only.
        if missed is not None and Path(output).name not in missed:
            continue
        rows.append((took, output))
    rows.sort(key=lambda row: (-row[0], row[1]))
    return rows


def report(args: argparse.Namespace) -> tuple[list[str], int]:
    """The Markdown report, and how many TUs are over the budget."""
    lines = [f"#### {args.title}"]
    try:
        seconds = read_ninja_log(Path(args.ninja_log))
    except OSError as e:
        return lines + ["", f"No Ninja log ({e}); compile times cannot be reported."], 0

    missed = None
    basis = "every compile edge (no sccache log given)"
    if args.sccache_log:
        try:
            missed = read_missed_objects(Path(args.sccache_log))
            basis = "compiles sccache did not serve from the cache"
        except OSError as e:
            basis = f"every compile edge (sccache log unreadable: {e})"
    sources = read_sources(Path(args.compile_commands)) if args.compile_commands else {}

    rows = slow_compiles(seconds, args.budget, missed)
    lines.append("")
    lines.append(
        f"{len(rows)} translation unit(s) over the {args.budget:g} s budget, "
        f"of {basis}. Wall-clock under parallel load: a warning, not a failure "
        "(.kiro/specs/heavy-translation-unit-split/ Requirement 2)."
    )
    if not rows:
        return lines, 0
    lines += ["", "| Seconds | Translation unit |", "|---:|---|"]
    for took, output in rows[:MAX_ROWS]:
        lines.append(f"| {took:.0f} | `{sources.get(output, output)}` |")
    if len(rows) > MAX_ROWS:
        lines.append(f"| | ... and {len(rows) - MAX_ROWS} more |")
    return lines, len(rows)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("ninja_log", help="build/.ninja_log")
    parser.add_argument("--budget", type=float, default=DEFAULT_BUDGET_S, help="seconds per TU")
    parser.add_argument("--sccache-log", help="sccache server log, to keep only cache misses")
    parser.add_argument("--compile-commands", help="compile_commands.json, to name sources")
    parser.add_argument("--title", default="Translation units over the compile budget")
    parser.add_argument("--summary", help="file to append the Markdown report to")
    args = parser.parse_args(argv)
    try:
        lines, count = report(args)
    except Exception as e:  # noqa: BLE001 -- a report must never fail the job
        lines, count = [f"#### {args.title}", "", f"report-slow-tus.py failed: {e}"], 0
    text = "\n".join(lines) + "\n"
    print(text, end="")
    if args.summary:
        try:
            with open(args.summary, "a", encoding="utf-8") as summary:
                summary.write(text)
        except OSError as e:
            print(f"report-slow-tus.py: cannot append to {args.summary}: {e}")
    if count:
        print(
            f"::warning title=Slow translation units::{count} translation unit(s) "
            f"compiled for longer than {args.budget:g} s; see the job summary"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

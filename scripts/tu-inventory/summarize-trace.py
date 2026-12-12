#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Reduces clang -ftime-trace files to one JSON line per translation unit.

Throwaway, measurement branch only (.kiro/specs/heavy-translation-unit-split/
task 1, .kiro/specs/shared-raft-instantiations/ task 1).

Usage: summarize-trace.py BUILD_DIR OBJECTS_FILE OUT_JSONL

For each object in OBJECTS_FILE it reads <object minus .o>.json and records:
  - total, frontend, optimizer and backend microseconds;
  - the time attributed to kythira::node<...> and kythira::multi_raft<...>,
    split into frontend (InstantiateClass/InstantiateFunction/CodeGen
    Function events naming them) and optimizer (per-function LLVM pass
    events whose mangled name is a member or local entity of them). Each is
    the UNION of matching intervals, so nested events are not counted twice;
  - the distinct template argument lists node<> and multi_raft<> were
    instantiated with (the type-level bundles);
  - the 15 templates with the most inclusive instantiation time, by name
    with template arguments stripped (inclusive of what they instantiate, so
    different templates overlap; one template's nested events are merged).
Events under the trace granularity (200 us) are missing, so every figure is
a lower bound.
"""

import json
import os
import re
import sys
from collections import defaultdict

FRONT = {"InstantiateClass", "InstantiateFunction", "CodeGen Function"}
STACKS = {
    "node": (re.compile(r"^kythira::node<"), re.compile(r"^\(?_Z(?:Z|NZ)?N7kythira4nodeI")),
    "multi_raft": (re.compile(r"^kythira::multi_raft<"),
                   re.compile(r"^\(?_Z(?:Z|NZ)?N7kythira10multi_raftI")),
}
CLASS_ARGS = {
    "node": re.compile(r"^kythira::node<(.*)>$"),
    "multi_raft": re.compile(r"^kythira::multi_raft<(.*)>$"),
}


def union(intervals):
    total = 0
    end = -1
    for start, stop in sorted(intervals):
        if stop <= end:
            continue
        total += stop - max(start, end)
        end = stop
    return total


def strip_args(name: str) -> str:
    out = []
    depth = 0
    for ch in name:
        if ch == "<":
            if depth == 0:
                out.append("<>")
            depth += 1
        elif ch == ">":
            depth = max(depth - 1, 0)
        elif depth == 0:
            out.append(ch)
    return "".join(out)


def summarize(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        events = json.load(fh).get("traceEvents", [])
    phases = defaultdict(int)
    spans = {k: {"front": [], "opt": []} for k in STACKS}
    bundles = {k: set() for k in STACKS}
    by_template = defaultdict(list)
    for e in events:
        if e.get("ph") != "X":
            continue
        name = e.get("name", "")
        dur = int(e.get("dur", 0))
        ts = int(e.get("ts", 0))
        detail = e.get("args", {}).get("detail", "")
        if name in ("ExecuteCompiler", "Frontend", "Optimizer", "Backend"):
            phases[name] += dur
        if not detail:
            continue
        if name in FRONT:
            for key, (demangled, _) in STACKS.items():
                if demangled.match(detail):
                    spans[key]["front"].append((ts, ts + dur))
            if name == "InstantiateClass":
                for key, rx in CLASS_ARGS.items():
                    m = rx.match(detail)
                    if m:
                        bundles[key].add(m.group(1))
            if name != "CodeGen Function":
                by_template[strip_args(detail)].append((ts, ts + dur))
        elif detail.startswith(("_Z", "(_Z")):
            for key, (_, mangled) in STACKS.items():
                if mangled.match(detail):
                    spans[key]["opt"].append((ts, ts + dur))
    # Union of each template's intervals: a recursive template (asio's
    # async_initiate nests in itself) must not count its nested events
    # again. The first inventory summed them and overstated those rows.
    top = sorted(((k, union(v)) for k, v in by_template.items()),
                 key=lambda kv: kv[1], reverse=True)[:15]
    return {
        "total_us": phases["ExecuteCompiler"],
        "frontend_us": phases["Frontend"],
        "optimizer_us": phases["Optimizer"],
        "backend_us": phases["Backend"],
        "stacks": {k: {"front_us": union(v["front"]), "opt_us": union(v["opt"])}
                   for k, v in spans.items()},
        "bundles": {k: sorted(v) for k, v in bundles.items()},
        "top_instantiations": top,
    }


def main() -> int:
    build_dir, objects_file, out = sys.argv[1:4]
    done = missing = 0
    with open(objects_file, encoding="utf-8") as fh, open(out, "w", encoding="utf-8") as sink:
        for obj in (line.strip() for line in fh):
            if not obj:
                continue
            trace = os.path.join(build_dir, re.sub(r"\.o$", "", obj) + ".json")
            if not os.path.exists(trace):
                missing += 1
                continue
            try:
                row = summarize(trace)
            except (OSError, ValueError) as err:
                print(f"{trace}: {err}", file=sys.stderr)
                missing += 1
                continue
            row["object"] = obj
            sink.write(json.dumps(row) + "\n")
            done += 1
    print(f"summarized {done} traces, {missing} missing")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Lists a build tree's compile edges and picks one shard of them.

Throwaway, measurement branch only (.kiro/specs/heavy-translation-unit-split/
task 1). Reads BUILD_DIR/build.ninja, finds every C/C++ compile edge (CMake's
CXX_COMPILER__* / C_COMPILER__* rules) and the job pool each one is in, sorts
the objects by path and deals them round-robin into COUNT shards, so the
pooled TUs of one directory spread across shards instead of landing on one.

Usage: shard.py BUILD_DIR INDEX COUNT OUT_DIR
Writes OUT_DIR/objects.txt (this shard's objects, relative to BUILD_DIR) and
OUT_DIR/edges.tsv (object, source, pool) for every edge in the tree.
"""

import os
import re
import sys

BUILD_RE = re.compile(r"^build (.+?): ((?:CXX|C)_COMPILER__\S+) (\S+)")


def unescape(path: str) -> str:
    return path.replace("$ ", " ").replace("$:", ":").replace("$$", "$")


def edges(build_ninja: str):
    current = None
    with open(build_ninja, encoding="utf-8") as fh:
        for line in fh:
            m = BUILD_RE.match(line)
            if m:
                if current:
                    yield current
                outputs = m.group(1).split(" | ")[0].strip()
                current = {"object": unescape(outputs.split(" ")[0]),
                           "source": unescape(m.group(3)), "pool": ""}
                continue
            if current is None:
                continue
            if line.startswith("  "):
                key, _, value = line.strip().partition(" = ")
                if key == "pool":
                    current["pool"] = value
            else:
                yield current
                current = None
    if current:
        yield current


def main() -> int:
    build_dir, index, count, out_dir = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
    all_edges = sorted(edges(os.path.join(build_dir, "build.ninja")), key=lambda e: e["object"])
    if not all_edges:
        print("no compile edges found", file=sys.stderr)
        return 1
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "edges.tsv"), "w", encoding="utf-8") as fh:
        for e in all_edges:
            fh.write(f"{e['object']}\t{e['source']}\t{e['pool']}\n")
    pattern = os.environ.get("TU_FILTER")
    if pattern:
        all_edges = [e for e in all_edges if re.search(pattern, e["object"])]
    mine = [e["object"] for i, e in enumerate(all_edges) if i % count == index]
    with open(os.path.join(out_dir, "objects.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(mine) + "\n")
    pooled = sum(1 for i, e in enumerate(all_edges) if i % count == index and e["pool"])
    print(f"{len(all_edges)} compile edges; shard {index}/{count}: {len(mine)} ({pooled} pooled)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

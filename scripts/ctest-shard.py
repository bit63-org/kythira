#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Split a configured build and its ctest suite into N parts that build in parallel.

The "Full suite (stdexec future backend)" CI leg built the whole default
target set on one runner and then ran every test. In December 2026 that took
5 h 24 m, of which 5 h was the build and 30 min the tests: the last ~140
compile steps were `heavy_tu` pool members (services/redis, dynamodb, the
module stacks), and a pool of depth 1 ran them one at a time for 3 h 20 m
while the runner's other workers sat idle. Splitting only the tests would
change nothing. Splitting the build does: each part has its own pool on its
own runner, so the pooled chain is divided between them.

Every part configures the same tree with the same flags, runs this script
with the same arguments and its own `--index`, and gets the same plan, so no
planning job and no artifact passing is needed. The plan:

1. Read the tests ctest would run (`ctest --show-only=json-v1` with the
   job's own filter) and group them into units: tests whose command starts
   with the same build output share a unit, and tests tied by a fixture or
   by DEPENDS share one too, so a fixture's setup always runs where its
   users do. ctest adds the setup tests itself when a user is selected.
2. Read build.ninja and work out, for every unit, which compile edges have to
   run to build what its tests reference: the executable, and any other
   build output named in its command line, environment or REQUIRED_FILES.
   A compile or custom command weighs 1, a `heavy_tu` compile
   `--heavy-weight` (40). Links are not weighed.
3. Every output of the default `all` target that no test references becomes
   a unit of its own, so the parts together still build everything `all`
   builds. That is the point of this leg: a target nobody tests still has to
   compile under the non-default backend. Such an output that needs no C or
   C++ compile at all (a copied file, a generated script) goes to every
   part, because a test may read it by a path no property names.
4. Units are handed out heaviest first. While a part is under an even share
   of the total (plus `--slack`), a unit goes to the part where it adds the
   least new work; once none has room, to the part that ends up lightest.
   Weights are unions of compile edges, so a library two units share counts
   once in a part that has both: units that share heavy code stay together,
   and only code nearly every test needs (the core libraries) is compiled by
   every part.

Outputs, for the part named by `--index`:

  --targets-out FILE   the Ninja targets to build, one per line
  --tests-out FILE     a ctest `-I` file selecting the part's tests by number
                       (absolute numbers, as `ctest -N` without a filter
                       prints them), with the filter given here already
                       applied. Pass it to ctest ALONE: with -L/-LE beside
                       it, ctest counts -I's numbers within the filtered
                       list instead, and selects the wrong tests.

It prints every part's weight and test count, so a lopsided split is visible
in each job's log. The plan depends only on build.ninja and the test list.

Usage:
  scripts/ctest-shard.py --build-dir DIR --parts N --index I \\
      --targets-out FILE --tests-out FILE [--heavy-weight W] \\
      [--floor N] [--summary FILE] [-- CTEST_FILTER_ARGS...]

  I counts from 1. Everything after `--` goes verbatim to ctest.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass, field


# ── build.ninja ──────────────────────────────────────────────────────────────


@dataclass
class Edge:
    rule: str
    outputs: list[str]
    inputs: list[str]  # explicit + implicit + order-only
    pool: str = ""


def _split_ninja_paths(text: str) -> list[str]:
    """Split a ninja path list on unescaped spaces and unescape `$ `, `$:`, `$$`."""
    out: list[str] = []
    cur: list[str] = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == "$" and i + 1 < len(text):
            cur.append(text[i + 1])
            i += 2
            continue
        if c == " ":
            if cur:
                out.append("".join(cur))
                cur = []
        else:
            cur.append(c)
        i += 1
    if cur:
        out.append("".join(cur))
    return out


def _find_unescaped(text: str, ch: str) -> int:
    i = 0
    while i < len(text):
        if text[i] == "$":
            i += 2
            continue
        if text[i] == ch:
            return i
        i += 1
    return -1


def _logical_lines(path: str):
    """Yield ninja lines with `$\\n` continuations joined."""
    with open(path, encoding="utf-8", errors="replace") as f:
        pending = ""
        for raw in f:
            line = raw.rstrip("\n")
            # A line continues when it ends in an odd number of `$`.
            stripped = line.rstrip("$")
            if (len(line) - len(stripped)) % 2 == 1:
                pending += line[:-1]
                continue
            if pending:
                # Leading whitespace of a continuation line is not significant.
                line = pending + line.lstrip()
                pending = ""
            yield line
        if pending:
            yield pending


def parse_ninja(path: str) -> tuple[list[Edge], dict[str, list[str]]]:
    """Return (edges, defaults). Follows `include` and `subninja`."""
    edges: list[Edge] = []
    phony_all: dict[str, list[str]] = {}
    base = os.path.dirname(path)
    current: Edge | None = None
    for line in _logical_lines(path):
        if not line or line.lstrip().startswith("#"):
            continue
        if line[0] in " \t":
            if current is not None:
                key, _, value = line.strip().partition("=")
                if key.strip() == "pool":
                    current.pool = value.strip()
            continue
        current = None
        if line.startswith("build "):
            body = line[len("build "):]
            colon = _find_unescaped(body, ":")
            if colon < 0:
                continue
            outs_text, rest = body[:colon], body[colon + 1:].strip()
            # Outputs: explicit [| implicit]
            outs = _split_ninja_paths(outs_text.replace(" | ", " "))
            outs = [o for o in outs if o != "|"]
            parts = _split_ninja_paths(rest)
            if not parts:
                continue
            rule, ins = parts[0], [p for p in parts[1:] if p not in ("|", "||", "|@")]
            # Validations (`|@`) are not needed to build the outputs; drop
            # everything after the marker.
            if "|@" in parts:
                cut = parts.index("|@")
                ins = [p for p in parts[1:cut] if p not in ("|", "||")]
            current = Edge(rule=rule, outputs=outs, inputs=ins)
            edges.append(current)
            if rule == "phony":
                for o in outs:
                    phony_all[o] = ins
        elif line.startswith("include ") or line.startswith("subninja "):
            inc = line.split(None, 1)[1].strip()
            inc_path = inc if os.path.isabs(inc) else os.path.join(base, inc)
            if os.path.exists(inc_path):
                sub_edges, sub_phony = parse_ninja(inc_path)
                edges.extend(sub_edges)
                phony_all.update(sub_phony)
    return edges, phony_all


def default_outputs(phony: dict[str, list[str]]) -> list[str]:
    """The real outputs behind `all`, with CMake's per-directory `<dir>/all`
    phony aliases expanded, so a directory is never one indivisible unit."""
    out: list[str] = []
    seen: set[str] = set()
    stack = list(reversed(phony.get("all", [])))
    while stack:
        name = stack.pop()
        if name in seen:
            continue
        seen.add(name)
        if name in phony:
            stack.extend(reversed(phony[name]))
        else:
            out.append(name)
    return out


def is_compile(edge: Edge) -> bool:
    if edge.rule == "phony":
        return False
    if edge.rule.startswith(("CXX_COMPILER", "C_COMPILER", "CUDA_COMPILER")):
        return True
    # A custom command (code generation, cargo, a copied file) is counted as
    # one ordinary compile: it can be slow, and a part should not run it
    # unless something there needs it.
    if edge.rule == "CUSTOM_COMMAND":
        return True
    return any(o.endswith((".o", ".obj", ".gch", ".pch")) for o in edge.outputs)


class Graph:
    """Closure of every build output over the compile edges it needs, as bitsets."""

    def __init__(self, edges: list[Edge], heavy_weight: int):
        self.producer: dict[str, int] = {}
        for idx, e in enumerate(edges):
            for o in e.outputs:
                self.producer[o] = idx
        self.edges = edges
        self.heavy_mask = 0
        self.light_mask = 0
        self.custom_mask = 0
        self.bit_of: dict[int, int] = {}
        for idx, e in enumerate(edges):
            if is_compile(e):
                bit = len(self.bit_of)
                self.bit_of[idx] = bit
                if e.pool == "heavy_tu":
                    self.heavy_mask |= 1 << bit
                else:
                    self.light_mask |= 1 << bit
                if e.rule == "CUSTOM_COMMAND":
                    self.custom_mask |= 1 << bit
        self.heavy_weight = heavy_weight
        self._closure: dict[int, int] = {}

    def has_output(self, path: str) -> bool:
        return path in self.producer

    def closure_of_edge(self, root: int) -> int:
        if root in self._closure:
            return self._closure[root]
        # Iterative post-order DFS; ninja graphs are acyclic.
        stack: list[tuple[int, bool]] = [(root, False)]
        while stack:
            idx, expanded = stack.pop()
            if idx in self._closure:
                continue
            deps = [self.producer[i] for i in self.edges[idx].inputs if i in self.producer]
            if not expanded:
                stack.append((idx, True))
                for d in deps:
                    if d not in self._closure:
                        stack.append((d, False))
                continue
            bits = 0
            if idx in self.bit_of:
                bits |= 1 << self.bit_of[idx]
            for d in deps:
                bits |= self._closure.get(d, 0)
            self._closure[idx] = bits
        return self._closure[root]

    def closure(self, outputs) -> int:
        bits = 0
        for o in outputs:
            if o in self.producer:
                bits |= self.closure_of_edge(self.producer[o])
        return bits

    def weight(self, bits: int) -> int:
        return (self.heavy_weight * (bits & self.heavy_mask).bit_count()
                + (bits & self.light_mask).bit_count())


# ── ctest ────────────────────────────────────────────────────────────────────


def ctest_json(build_dir: str, extra: list[str]) -> dict:
    cmd = ["ctest", "--test-dir", build_dir, "--show-only=json-v1", *extra]
    res = subprocess.run(cmd, check=True, capture_output=True, text=True)
    return json.loads(res.stdout)


_CMAKE_ARG = re.compile(r'\[(=*)\[(.*?)\]\1\]|"((?:[^"\\]|\\.)*)"|([^\s()"]+)', re.S)


def _cmake_args(text: str) -> list[str]:
    out = []
    for m in _CMAKE_ARG.finditer(text):
        if m.group(2) is not None:
            out.append(m.group(2))
        elif m.group(3) is not None:
            out.append(re.sub(r"\\(.)", r"\1", m.group(3)))
        else:
            out.append(m.group(4))
    return out


def ctest_commands(build_dir: str) -> dict[str, list[str]]:
    """Every test's command line, read from the CTestTestfile.cmake files.

    `ctest --show-only=json-v1` leaves a test's "command" out while its
    executable does not exist yet, which is every test before the build, so
    the plan reads the add_test() calls CMake wrote instead. CMake writes
    each on one line with generator expressions already expanded.
    """
    commands: dict[str, list[str]] = {}
    for dirpath, _dirs, files in os.walk(build_dir):
        if "CTestTestfile.cmake" not in files:
            continue
        with open(os.path.join(dirpath, "CTestTestfile.cmake"), encoding="utf-8",
                  errors="replace") as f:
            for line in f:
                line = line.strip()
                if line.startswith("add_test(") and line.endswith(")"):
                    args = _cmake_args(line[len("add_test("):-1])
                    if args:
                        commands.setdefault(args[0], args[1:])
    return commands


def props(test: dict) -> dict:
    return {p["name"]: p["value"] for p in test.get("properties", [])}


def referenced_outputs(test: dict, commands: dict[str, list[str]], build_dir: str,
                       graph: Graph) -> list[str]:
    """Build outputs a test names: its command, environment, REQUIRED_FILES."""
    texts: list[str] = list(test.get("command") or commands.get(test["name"], []))
    p = props(test)
    for key in ("ENVIRONMENT", "ENVIRONMENT_MODIFICATION", "REQUIRED_FILES"):
        v = p.get(key)
        if isinstance(v, list):
            texts.extend(str(x) for x in v)
        elif v:
            texts.append(str(v))
    root = os.path.realpath(build_dir).rstrip("/") + "/"
    roots = {root, os.path.abspath(build_dir).rstrip("/") + "/"}
    found: list[str] = []
    seen = set()
    for t in texts:
        for r in roots:
            for m in re.finditer(re.escape(r) + r"([^\s:;,=\"']+)", t):
                rel = os.path.normpath(m.group(1))
                if rel not in seen and graph.has_output(rel):
                    seen.add(rel)
                    found.append(rel)
    return found


class UnionFind:
    def __init__(self):
        self.parent: dict = {}

    def find(self, x):
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


@dataclass
class Unit:
    tests: list[str] = field(default_factory=list)
    outputs: set[str] = field(default_factory=set)
    bits: int = 0
    key: str = ""


def plan(build_dir: str, parts: int, heavy_weight: int, slack: float,
         ctest_filter: list[str]):
    ninja_path = os.path.join(build_dir, "build.ninja")
    edges, phony = parse_ninja(ninja_path)
    graph = Graph(edges, heavy_weight)

    commands = ctest_commands(build_dir)
    everything = ctest_json(build_dir, [])
    numbers = {t["name"]: i + 1 for i, t in enumerate(everything.get("tests", []))}
    by_name = {t["name"]: t for t in everything.get("tests", [])}
    selected = [t["name"] for t in ctest_json(build_dir, ctest_filter).get("tests", [])]

    selected_set = set(selected)
    uf = UnionFind()
    refs: dict[str, list[str]] = {}
    fixture_members: dict[str, list[str]] = defaultdict(list)
    # Fixture setups/cleanups ctest will pull in for the selected tests, even
    # if the filter itself excludes them.
    wanted = set(selected)
    for name in selected:
        for fx in props(by_name[name]).get("FIXTURES_REQUIRED", []) or []:
            for other, t in by_name.items():
                p = props(t)
                if fx in (p.get("FIXTURES_SETUP") or []) or fx in (p.get("FIXTURES_CLEANUP") or []):
                    wanted.add(other)
    for name in sorted(wanted, key=lambda n: numbers[n]):
        t = by_name[name]
        r = referenced_outputs(t, commands, build_dir, graph)
        refs[name] = r
        uf.find(("test", name))
        if r:
            uf.union(("test", name), ("exe", r[0]))
        p = props(t)
        for key in ("FIXTURES_SETUP", "FIXTURES_CLEANUP", "FIXTURES_REQUIRED"):
            for fx in p.get(key) or []:
                fixture_members[fx].append(name)
                uf.union(("test", name), ("fixture", fx))
        for dep in p.get("DEPENDS") or []:
            if dep in wanted:
                uf.union(("test", name), ("test", dep))

    units: dict = {}
    for name in sorted(wanted, key=lambda n: numbers[n]):
        root = uf.find(("test", name))
        u = units.setdefault(root, Unit(key=name))
        # A setup or cleanup the filter excludes is not counted as one of
        # the part's tests (ctest adds it on its own), but its binary is
        # still built.
        if name in selected_set:
            u.tests.append(name)
        u.outputs.update(refs[name])

    # Default outputs nobody's test references.
    referenced = set().union(*(u.outputs for u in units.values())) if units else set()
    everywhere: set[str] = set()
    for out in default_outputs(phony):
        if out in referenced:
            continue
        bits = graph.closure([out])
        if (bits & ~graph.custom_mask) == 0:
            # No C or C++ compile, only custom commands (a copied file, a
            # generated script): build it in every part, because a test may
            # read it by a path none of its properties names. One that needs
            # only code the tests already compile is a unit like any other,
            # and the greedy pass below sends it where that code is.
            everywhere.add(out)
            continue
        units[("all", out)] = Unit(outputs={out}, key=out)

    for u in units.values():
        u.bits = graph.closure(u.outputs)

    order = sorted(units.values(), key=lambda u: (-graph.weight(u.bits), u.key))
    union = 0
    for u in order:
        union |= u.bits
    # A part may grow to `target` before the next one is preferred. Below it,
    # a unit goes where it adds the least new work, so units that share code
    # stay together rather than each part compiling that code again; past
    # it, to the part that ends up lightest.
    target = graph.weight(union) * (1 + slack) / parts
    shard_bits = [0] * parts
    shard_units: list[list[Unit]] = [[] for _ in range(parts)]
    for u in order:
        cands = []
        for i in range(parts):
            after = graph.weight(shard_bits[i] | u.bits)
            added = after - graph.weight(shard_bits[i])
            cands.append((after <= target, added, after, i))
        fitting = [c for c in cands if c[0]]
        if fitting:
            best = min(fitting, key=lambda c: (c[1], c[2], c[3]))[3]
        else:
            best = min(cands, key=lambda c: (c[2], c[3]))[3]
        shard_bits[best] |= u.bits
        shard_units[best].append(u)

    return graph, shard_bits, shard_units, everywhere, numbers, len(selected)


def main() -> int:
    argv = sys.argv[1:]
    ctest_filter: list[str] = []
    if "--" in argv:
        cut = argv.index("--")
        argv, ctest_filter = argv[:cut], argv[cut + 1:]
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--build-dir", required=True)
    ap.add_argument("--parts", type=int, required=True)
    ap.add_argument("--index", type=int, required=True, help="1-based part number")
    ap.add_argument("--targets-out", required=True)
    ap.add_argument("--tests-out", required=True)
    # 40, measured on the first split run (PR #1445, December 2026): a part
    # with 816 ordinary compiles and no heavy_tu ones built in 45 minutes
    # at -j3, about 3.3 s of wall time each, while on the unsplit leg the
    # 124 pooled compiles ran serially for about 5.4 hours, about 156 s
    # each. A pooled compile runs alone in its part's pool, so its wall
    # cost is roughly 40 ordinary ones; with a lower weight the plan put
    # 79 of the 124 into one part.
    ap.add_argument("--heavy-weight", type=int, default=40,
                    help="weight of a heavy_tu compile relative to an ordinary one (default 40)")
    ap.add_argument("--slack", type=float, default=0.10,
                    help="how far past an even split a part may grow to keep shared code "
                         "together (default 0.10)")
    ap.add_argument("--floor", type=int, default=0,
                    help="fail if the filter selects fewer tests than this in all parts "
                         "together (a part's own count can be small)")
    ap.add_argument("--summary", help="append a Markdown table to this file")
    args = ap.parse_args(argv)
    if not 1 <= args.index <= args.parts:
        ap.error(f"--index must be in 1..{args.parts}")

    graph, shard_bits, shard_units, everywhere, numbers, n_selected = plan(
        args.build_dir, args.parts, args.heavy_weight, args.slack, ctest_filter)

    total_bits = 0
    for b in shard_bits:
        total_bits |= b
    rows = []
    for i in range(args.parts):
        n_tests = sum(len(u.tests) for u in shard_units[i])
        heavy = (shard_bits[i] & graph.heavy_mask).bit_count()
        light = (shard_bits[i] & graph.light_mask).bit_count()
        rows.append((i + 1, graph.weight(shard_bits[i]), heavy, light, n_tests))
    print(f"[ctest-shard] {n_selected} tests, {args.parts} parts, "
          f"union weight {graph.weight(total_bits)} "
          f"({(total_bits & graph.heavy_mask).bit_count()} heavy_tu + "
          f"{(total_bits & graph.light_mask).bit_count()} other compiles)")
    for part, w, heavy, light, n in rows:
        mark = "  <- this job" if part == args.index else ""
        print(f"[ctest-shard] part {part}: weight {w} ({heavy} heavy_tu + {light} other), "
              f"{n} tests{mark}")
    if n_selected < args.floor:
        print(f"[ctest-shard] ERROR: the filter selects {n_selected} tests, below the "
              f"floor of {args.floor}", file=sys.stderr)
        return 1
    assigned = sum(r[4] for r in rows)
    if assigned != n_selected:
        print(f"[ctest-shard] ERROR: assigned {assigned} tests, selected {n_selected}",
              file=sys.stderr)
        return 1

    mine = shard_units[args.index - 1]
    targets = sorted(set().union(*(u.outputs for u in mine)) | everywhere) if mine else sorted(everywhere)
    tests = sorted({numbers[t] for u in mine for t in u.tests})
    with open(args.targets_out, "w", encoding="utf-8") as f:
        f.write("".join(t + "\n" for t in targets))
    with open(args.tests_out, "w", encoding="utf-8") as f:
        # ctest -I file format: Start,End,Stride,test#,test#,...  Start and End
        # of 0 select nothing by range, so only the listed numbers run.
        if tests:
            f.write("0,0,0," + ",".join(str(n) for n in tests) + "\n")
        else:
            f.write("0,0,0\n")
    print(f"[ctest-shard] part {args.index}: {len(targets)} targets -> {args.targets_out}, "
          f"{len(tests)} tests -> {args.tests_out}")

    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as f:
            f.write(f"### Test suite split: part {args.index} of {args.parts}\n\n")
            f.write("| part | weight | heavy_tu compiles | other compiles | tests |\n")
            f.write("|---:|---:|---:|---:|---:|\n")
            for part, w, heavy, light, n in rows:
                name = f"**{part}**" if part == args.index else str(part)
                f.write(f"| {name} | {w} | {heavy} | {light} | {n} |\n")
            f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

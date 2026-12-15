#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Joins the shard results of the translation-unit inventory into Markdown.

Throwaway, measurement branch only (.kiro/specs/heavy-translation-unit-split/
task 1, .kiro/specs/shared-raft-instantiations/ task 1).

Usage: report.py ARTIFACTS_DIR OUT_DIR

ARTIFACTS_DIR holds one directory per shard, named tu-<leg>-<index>, each with
tu.log (timed-compiler.sh), edges.tsv (shard.py) and, for clang legs,
traces.jsonl (summarize-trace.py). Writes OUT_DIR/report.md and
OUT_DIR/tus.tsv (every TU, every leg).
"""

import json
import os
import re
import sys
from collections import defaultdict

HEAVY_S = 60.0


def load(art_dir):
    legs = defaultdict(dict)       # leg -> object -> row
    sources = {}
    pools = {}
    traces = defaultdict(dict)     # leg -> object -> trace summary
    for shard in sorted(os.listdir(art_dir)):
        m = re.match(r"^tu-(.+)-(\d+)$", shard)
        if not m:
            continue
        leg = m.group(1)
        base = os.path.join(art_dir, shard)
        edges = os.path.join(base, "edges.tsv")
        if os.path.exists(edges):
            with open(edges, encoding="utf-8") as fh:
                for line in fh:
                    obj, src, pool = (line.rstrip("\n").split("\t") + ["", ""])[:3]
                    sources[obj] = src
                    pools[obj] = pool
        log = os.path.join(base, "tu.log")
        if os.path.exists(log):
            with open(log, encoding="utf-8") as fh:
                for line in fh:
                    parts = line.rstrip("\n").split("\t")
                    if len(parts) != 6 or not parts[1]:
                        continue
                    obj, wall, user, sys_s, rss, rc = parts
                    legs[leg][obj] = {"wall": float(wall), "cpu": float(user) + float(sys_s),
                                      "rss_mib": int(rss) / 1024.0, "rc": int(rc)}
        tr = os.path.join(base, "traces.jsonl")
        if os.path.exists(tr):
            with open(tr, encoding="utf-8") as fh:
                for line in fh:
                    row = json.loads(line)
                    traces[leg][row["object"]] = row
    return legs, sources, pools, traces


def rel(src):
    src = re.sub(r"^.*?/(?=(cmd|src|tests|services|examples|include|tools)/)", "", src)
    return src


def is_test(src):
    s = rel(src)
    return s.startswith("tests/") or "/tests/" in s


def fmt_s(v):
    return "" if v is None else f"{v:.0f}"


def main():
    art_dir, out_dir = sys.argv[1], sys.argv[2]
    legs, sources, pools, traces = load(art_dir)
    os.makedirs(out_dir, exist_ok=True)
    leg_names = sorted(legs)
    trace_leg = next((l for l in leg_names if traces.get(l)), None)
    out = []
    out.append("## Per-leg totals\n")
    out.append("| Leg | TUs | Failed | Summed compile (min) | Pooled TUs | Pooled summed (min) | Largest RSS (GiB) |")
    out.append("|---|---|---|---|---|---|---|")
    for leg in leg_names:
        rows = legs[leg]
        pooled = [r for o, r in rows.items() if pools.get(o)]
        failed = sum(1 for r in rows.values() if r["rc"] != 0)
        out.append(f"| {leg} | {len(rows)} | {failed} | {sum(r['wall'] for r in rows.values()) / 60:.0f} | "
                   f"{len(pooled)} | {sum(r['wall'] for r in pooled) / 60:.0f} | "
                   f"{max((r['rss_mib'] for r in rows.values()), default=0) / 1024:.1f} |")
    out.append("\nPooled summed time is the floor of the `heavy_tu` serial tail: "
               "the pool runs one at a time.\n")

    heavy = sorted({o for leg in leg_names for o, r in legs[leg].items() if r["wall"] >= HEAVY_S},
                   key=lambda o: -max(legs[l].get(o, {}).get("wall", 0) for l in leg_names))
    out.append(f"## TUs over {HEAVY_S:.0f} s on any leg ({len(heavy)})\n")
    header = "| TU | Pool | " + " | ".join(f"{l} s / GiB" for l in leg_names)
    header += " | node / multi_raft share (clang) | Top instantiations (clang, inclusive s) |"
    out.append(header)
    out.append("|" + "---|" * (len(leg_names) + 4))
    for o in heavy:
        cells = []
        for l in leg_names:
            r = legs[l].get(o)
            cells.append("" if r is None else f"{r['wall']:.0f} / {r['rss_mib'] / 1024:.1f}")
        share = top = ""
        t = traces.get(trace_leg, {}).get(o) if trace_leg else None
        if t and t["total_us"]:
            n = t["stacks"]["node"]
            mr = t["stacks"]["multi_raft"]
            share = (f"{100 * (n['front_us'] + n['opt_us']) / t['total_us']:.0f}% / "
                     f"{100 * (mr['front_us'] + mr['opt_us']) / t['total_us']:.0f}%")
            top = "; ".join(f"`{name[:70]}` {us / 1e6:.0f}" for name, us in t["top_instantiations"][:3])
        out.append(f"| `{rel(sources.get(o, o))}` | {pools.get(o) or '-'} | " + " | ".join(cells)
                   + f" | {share} | {top} |")

    if trace_leg:
        out.append(f"\n## Raft stack instantiation cost ({trace_leg}, lower bound)\n")
        tot = defaultdict(float)
        bundle_tus = {"node": defaultdict(list), "multi_raft": defaultdict(list)}
        for o, t in traces[trace_leg].items():
            group = "test" if is_test(sources.get(o, "")) else "non-test"
            tot[(group, "all")] += t["total_us"]
            for k in ("node", "multi_raft"):
                tot[(group, k)] += t["stacks"][k]["front_us"] + t["stacks"][k]["opt_us"]
                for b in t["bundles"][k]:
                    bundle_tus[k][b].append(rel(sources.get(o, o)))
        out.append("| TUs | Summed compile (min) | node<> (min) | multi_raft<> (min) |")
        out.append("|---|---|---|---|")
        for g in ("test", "non-test"):
            a = tot[(g, "all")] / 6e7
            out.append(f"| {g} | {a:.0f} | {tot[(g, 'node')] / 6e7:.0f} | {tot[(g, 'multi_raft')] / 6e7:.0f} |")
        for k in ("node", "multi_raft"):
            out.append(f"\n### {k}<> bundles by number of TUs instantiating them\n")
            out.append("| TUs | Test TUs | Template arguments |")
            out.append("|---|---|---|")
            for b, tus in sorted(bundle_tus[k].items(), key=lambda kv: -len(kv[1]))[:40]:
                tests = sum(1 for s in tus if s.startswith("tests/") or "/tests/" in s)
                out.append(f"| {len(tus)} | {tests} | `{b[:300]}` |")
    with open(os.path.join(out_dir, "report.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")
    with open(os.path.join(out_dir, "tus.tsv"), "w", encoding="utf-8") as fh:
        fh.write("source\tpool\t" + "\t".join(f"{l}_wall_s\t{l}_cpu_s\t{l}_rss_mib" for l in leg_names) + "\n")
        for o in sorted(set().union(*[set(legs[l]) for l in leg_names]) if leg_names else []):
            cells = []
            for l in leg_names:
                r = legs[l].get(o)
                cells += ["", "", ""] if r is None else [f"{r['wall']:.1f}", f"{r['cpu']:.1f}", f"{r['rss_mib']:.0f}"]
            fh.write(f"{rel(sources.get(o, o))}\t{pools.get(o, '')}\t" + "\t".join(cells) + "\n")
    bundles = {}
    if trace_leg:
        for o, t in traces[trace_leg].items():
            bundles[rel(sources.get(o, o))] = t["bundles"]
    with open(os.path.join(out_dir, "bundles.json"), "w", encoding="utf-8") as fh:
        json.dump(bundles, fh, indent=1, sort_keys=True)
    print("\n".join(out))


if __name__ == "__main__":
    main()

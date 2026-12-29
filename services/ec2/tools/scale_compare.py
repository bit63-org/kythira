#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Compares a scale harness result with the stored baseline
(.kiro/specs/ec2-controller-scale/ task 1, Requirement 11.3).

    scale_compare.py --baseline FILE (--result FILE | --run BINARY --scenario FILE)
                     [--update]

The baseline is a JSON object keyed by scenario name:

    {"ci-smoke": {"recorded": "...", "metrics": {...},
                  "max_ratio": 1.10, "ratios": {"name": 2.0},
                  "lower_is_worse": ["placements"], "ignore": ["wall_s"]}}

A metric fails when it rises above baseline x ratio (its own in "ratios",
else "max_ratio"), or, for a name in "lower_is_worse", falls below
baseline / ratio. A zero baseline fails on any rise above 0.5 (the
counts are whole numbers). Names in "ignore" are reported, never
checked; a metric in the result but not the baseline is reported as new.
--update rewrites the scenario's "metrics" from the result (keeping its
thresholds), which is how a change that moves a number on purpose
records the new baseline in the same commit.

Exit status: 0 when every metric holds, 1 on a regression, 2 on bad
input.
"""

import argparse
import datetime
import json
import subprocess
import sys
import tempfile


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def compare(entry, result):
    """Returns (lines, failed)."""
    base = entry.get("metrics", {})
    got = result["metrics"]
    default = float(entry.get("max_ratio", 1.10))
    ratios = entry.get("ratios", {})
    lower = set(entry.get("lower_is_worse", []))
    ignore = set(entry.get("ignore", []))
    lines = []
    failed = False
    for name in sorted(set(base) | set(got)):
        if name not in got:
            lines.append(f"MISSING {name}: baseline {base[name]}, absent from the result")
            failed = True
            continue
        value = float(got[name])
        if name not in base:
            lines.append(f"new     {name}: {value}")
            continue
        was = float(base[name])
        ratio = float(ratios.get(name, default))
        if name in ignore:
            lines.append(f"info    {name}: {value} (baseline {was})")
            continue
        if name in lower:
            bad = value < was / ratio
        elif was == 0:
            bad = value > 0.5
        else:
            bad = value > was * ratio
        tag = "FAIL   " if bad else "ok     "
        failed = failed or bad
        lines.append(f"{tag} {name}: {value} (baseline {was}, ratio {ratio})")
    return lines, failed


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--baseline", required=True)
    p.add_argument("--result")
    p.add_argument("--run")
    p.add_argument("--scenario")
    p.add_argument("--update", action="store_true")
    a = p.parse_args()
    if bool(a.result) == bool(a.run) or (a.run and not a.scenario):
        p.error("give --result, or --run with --scenario")
    try:
        baseline = load(a.baseline)
        if a.run:
            with tempfile.NamedTemporaryFile(suffix=".json") as out:
                subprocess.run([a.run, "--scenario", a.scenario, "--out", out.name], check=True)
                result = load(out.name)
        else:
            result = load(a.result)
    except (OSError, ValueError, subprocess.CalledProcessError) as e:
        print(f"scale_compare: {e}", file=sys.stderr)
        return 2
    name = result.get("scenario")
    if a.update:
        entry = baseline.setdefault(name, {"max_ratio": 1.10, "ignore": ["wall_s"]})
        entry["metrics"] = result["metrics"]
        entry["recorded"] = datetime.date.today().isoformat()
        with open(a.baseline, "w", encoding="utf-8") as f:
            json.dump(baseline, f, indent=2, sort_keys=True)
            f.write("\n")
        print(f"scale_compare: recorded {name} in {a.baseline}")
        return 0
    if name not in baseline:
        print(f"scale_compare: no baseline for scenario {name!r}", file=sys.stderr)
        return 2
    lines, failed = compare(baseline[name], result)
    print(f"scenario {name}")
    for line in lines:
        print("  " + line)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

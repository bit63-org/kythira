#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Compares compile_commands.json across KYTHIRA_TEST_OPTIMIZATION levels.

Throwaway, measurement branch only (.kiro/specs/test-optimization-level/
task 1's full-tree check, run from task 2's workflow).

Usage: diff-compile-commands.py BASE DEFAULT O2 O1   (build directories)

Checks, printing every violation and exiting 1 on any:
- DEFAULT's commands are byte-identical to BASE's (no knob given);
- in O2 and O1, a command differs from BASE's only for an object built in a
  test directory (tests/ or services/<svc>/tests/), every changed command keeps
  -DNDEBUG, and carries the level's -O flag;
- the set of sources is the same in every tree.
Also prints, per level, how many commands changed and how many test-
directory commands kept -O3 (the performance/benchmark opt-back).
"""

import json
import os
import re
import sys

TEST_DIR = re.compile(r"^(tests/|services/[^/]+/tests/)")


def load(build_dir: str) -> dict:
    with open(os.path.join(build_dir, "compile_commands.json"), encoding="utf-8") as fh:
        entries = json.load(fh)
    bdir = os.path.abspath(build_dir)
    out = {}
    for e in entries:
        # Keyed by the object, relative to the build directory: the object's
        # directory is the target's, which is what the knob scopes by (a
        # test target may compile a source that lives outside tests/).
        obj = e.get("output", "")
        if obj.startswith(bdir + "/"):
            obj = obj[len(bdir) + 1:]
        cmd = e.get("command") or " ".join(e["arguments"])
        # Build directories differ by name only; normalise them.
        cmd = cmd.replace(bdir, "@B@")
        out[(obj, e["file"])] = cmd
    return out


def main() -> int:
    base_dir, default_dir, o2_dir, o1_dir = sys.argv[1:5]
    base = load(base_dir)
    bad = 0
    for name, d in (("default", default_dir), ("O2", o2_dir), ("O1", o1_dir)):
        tree = load(d)
        if set(tree) != set(base):
            diff = sorted(set(tree) ^ set(base))
            print(f"{name}: entry set differs ({len(diff)} entries), e.g. {diff[:4]}")
            bad += 1
        changed = kept_o3 = tests = 0
        for key, cmd in tree.items():
            if key not in base:
                continue
            src = key[0]
            in_tests = bool(TEST_DIR.match(src))  # the object's directory
            tests += in_tests
            if cmd == base[key]:
                if in_tests and name != "default":
                    kept_o3 += 1
                continue
            changed += 1
            if name == "default":
                print(f"default: {src} changed")
                bad += 1
            elif not in_tests:
                print(f"{name}: non-test {src} changed")
                bad += 1
            elif "-DNDEBUG" not in cmd.split():
                print(f"{name}: {src} lost -DNDEBUG")
                bad += 1
            elif f"-{name}" not in cmd.split():
                print(f"{name}: {src} changed without -{name}")
                bad += 1
        print(f"{name}: {len(tree)} commands, {tests} in test directories, "
              f"{changed} changed, {kept_o3} test-directory commands unchanged")
    print("OK" if not bad else f"{bad} problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Warn when a test defines a Raft bundle that a canonical one already is.

.kiro/specs/shared-raft-instantiations/ Requirement 6.2. The canonical test
bundles live in the CANONICAL headers below, each with an `extern template`
and one explicit instantiation in a test library, so every test that uses one
links that instantiation instead of compiling node<> (and sometimes
multi_raft<>'s group node<> and the Redis gateway) again. A new test that
copies the 40-line struct instead compiles all of it again; this check finds
that copy.

A bundle is a struct that defines both `append_entries_request_type` and
`state_machine_type`. Each is reduced to a map from member alias to its
normalised right-hand side:

  * comments and whitespace are dropped;
  * a base class's members are merged in first (`struct x : y {` where y is a
    bundle in the same file or a canonical one), so derived bundles such as
    sim_kv_learner compare as their full member list;
  * file-level `using NAME = ...;` aliases are substituted into the
    right-hand sides, so `state_machine_type = txn_sm_type` compares as what
    txn_sm_type names;
  * a bundle with a preprocessor conditional inside it (`#if` choosing a
    member) is skipped: it is a different bundle per build configuration;
  * the namespace qualifiers `kythira::`, `kythira::testing::` and
    `kythira::test_bundles::` are dropped, so a test that writes
    `fabric_client` after `using kythira::testing::fabric_client;` compares
    equal to the canonical header's qualified name.

A test bundle whose map equals a canonical bundle's is reported as a GitHub
warning annotation (`::warning file=...`) and the script exits 0: the
check warns, it never fails the build (Requirement 6.2). Pass --strict to
exit 1 instead, which the fixture tests use.

A bundle that must stay separate on purpose (it is compiled with different
definitions, such as FIU_ENABLE, so sharing would break the one-definition
rule) is marked on the line before its `struct` with

    // raft-bundle-check: allow <reason>

Run from the repository root: python3 scripts/check_duplicate_raft_bundles.py
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

CANONICAL = (
    "tests/support/raft_bundles.hpp",
    "tests/support/multi_raft_bundles.hpp",
    "services/redis/tests/support/redis_raft_bundles.hpp",
)

ALLOW_MARK = "raft-bundle-check: allow"

_STRUCT_RE = re.compile(r"^[ \t]*struct[ \t]+(\w+)[ \t]*(?::[ \t]*([\w:]+))?[ \t]*\{", re.M)
_USING_MEMBER_RE = re.compile(r"\busing\s+(\w+)\s*=\s*([^;]*);")
_FILE_ALIAS_RE = re.compile(r"^using\s+(\w+)\s*=\s*([^;]*);", re.M)
_QUALIFIERS = ("kythira::test_bundles::", "kythira::testing::", "kythira::", "::")


def _strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def _norm(rhs: str) -> str:
    rhs = " ".join(rhs.split())
    for q in _QUALIFIERS[:-1]:
        rhs = rhs.replace(q, "")
    # A leading global qualifier (`::group_id_type`) names the same thing.
    rhs = re.sub(r"(?<![\w>])::", "", rhs)
    return re.sub(r"\s*([<>,:])\s*", r"\1", rhs)


def _struct_body(text: str, open_brace: int) -> str | None:
    depth = 0
    for i in range(open_brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace + 1 : i]
    return None


class Bundle:
    def __init__(self, path: str, line: int, name: str, base: str | None,
                 members: dict[str, str], allowed: bool) -> None:
        self.path = path
        self.line = line
        self.name = name
        self.base = base
        self.members = members
        self.allowed = allowed


def parse_bundles(path: Path, rel: str) -> list[Bundle]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    raw_lines = raw.splitlines()
    text = _strip_comments(raw)
    file_aliases = {m.group(1): m.group(2) for m in _FILE_ALIAS_RE.finditer(text)}
    out: list[Bundle] = []
    for m in _STRUCT_RE.finditer(text):
        body = _struct_body(text, m.end() - 1)
        if body is None:
            continue
        if re.search(r"^\s*#\s*if", body, re.M):
            # A member chosen by the preprocessor is a different bundle per
            # build configuration; text cannot say which one the test gets.
            continue
        members = {mm.group(1): mm.group(2) for mm in _USING_MEMBER_RE.finditer(body)}
        if "append_entries_request_type" not in members and m.group(2) is None:
            continue
        if "state_machine_type" not in members and m.group(2) is None:
            continue
        # Substitute file-level aliases (a few rounds covers chains such as
        # txn_sm_type -> transactional_state_machine<kv_type, ...> -> ...),
        # but never a member name, which the bundle defines itself.
        resolved = {}
        for k, v in members.items():
            for _ in range(4):
                nv = v
                for a, av in file_aliases.items():
                    if a in members or a == m.group(1):
                        continue
                    nv = re.sub(r"(?<![\w:])" + re.escape(a) + r"\b", av, nv)
                if nv == v:
                    break
                v = nv
            resolved[k] = _norm(v)
        line = text.count("\n", 0, m.start()) + 1
        prev = raw_lines[line - 2] if line >= 2 else ""
        out.append(Bundle(rel, line, m.group(1), m.group(2), resolved, ALLOW_MARK in prev))
    return out


def _flatten(b: Bundle, by_name: dict[str, Bundle], seen: set[str] | None = None) -> dict[str, str] | None:
    if b.base is None:
        return dict(b.members)
    seen = seen or set()
    base_name = b.base.split("::")[-1]
    base = by_name.get(base_name)
    if base is None or base_name in seen:
        return None
    flat = _flatten(base, by_name, seen | {b.name})
    if flat is None:
        return None
    flat.update(b.members)
    return flat


def is_bundle(members: dict[str, str] | None) -> bool:
    return bool(members) and "append_entries_request_type" in members and "state_machine_type" in members


def find_duplicates(root: Path) -> list[tuple[Bundle, str]]:
    canonical: dict[str, Bundle] = {}
    for rel in CANONICAL:
        p = root / rel
        if p.exists():
            for b in parse_bundles(p, rel):
                canonical[b.name] = b
    canon_flat: dict[str, dict[str, str]] = {}
    for name, b in canonical.items():
        flat = _flatten(b, canonical)
        if is_bundle(flat):
            canon_flat[name] = flat

    candidates: list[Path] = []
    for base in [root / "tests", *sorted((root / "services").glob("*/tests"))]:
        if base.is_dir():
            candidates += sorted(base.rglob("*.cpp")) + sorted(base.rglob("*.hpp"))

    found: list[tuple[Bundle, str]] = []
    canon_paths = {str((root / c).resolve()) for c in CANONICAL}
    for path in candidates:
        if str(path.resolve()) in canon_paths:
            continue
        rel = path.relative_to(root).as_posix()
        bundles = parse_bundles(path, rel)
        local = {b.name: b for b in bundles}
        lookup = {**canonical, **local}
        for b in bundles:
            if b.allowed:
                continue
            flat = _flatten(b, lookup)
            if not is_bundle(flat):
                continue
            for cname, cflat in canon_flat.items():
                if flat == cflat:
                    found.append((b, cname))
                    break
    return found


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=".", help="repository root (default: .)")
    ap.add_argument("--strict", action="store_true", help="exit 1 when a duplicate is found")
    args = ap.parse_args(argv)
    root = Path(args.root)
    found = find_duplicates(root)
    for b, cname in found:
        print(
            f"::warning file={b.path},line={b.line}::{b.name} is the same bundle as "
            f"kythira::test_bundles::{cname}; use the canonical one so the test links its "
            f"shared instantiation (see .kiro/steering/test-execution-standards.md)"
        )
    print(f"check_duplicate_raft_bundles: {len(found)} duplicate(s) of a canonical bundle")
    return 1 if (found and args.strict) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

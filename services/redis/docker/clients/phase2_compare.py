#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Compare Kythira's phase2_check.py answers with the AWS ones
(.kiro/specs/redis-general-data-types/ Requirement 36, task 35).

    phase2_compare.py AWS_DIR KYTHIRA_JSON [--expected FILE]

AWS_DIR holds one phase2_check.py result per AWS target
(services/redis/tests/differential/recs/aws/phase2/: ElastiCache
serverless Valkey and Redis OSS, ElastiCache cluster mode and MemoryDB,
recorded by the AWS interop bundle). KYTHIRA_JSON is the same script's
answers against the client-suite cluster.

A check passes when Kythira answers it the way at least one AWS target
does. The four targets disagree with each other on most checks (serverless
refuses keyless scripts, MemoryDB refuses ACL SETUSER, and so on), so
"like one of them" is the bar a client can rely on: code that works
against that target works against Kythira. Before comparing:

- a cluster client's per-node answer of one distinct value
  (phase2_check.py's merged()) is that value, so `["\\"lib\\""]` from the
  cluster-mode cache and `"lib"` from MemoryDB are the same answer;
- error text compares without case, so `unknown subcommand 'SETUSER'` and
  `unknown subcommand 'setuser'` are the same answer.

Some checks describe the deployment rather than the server, and are held
to what every AWS target shares instead (SHAPE below): slot coverage and
cluster state, not node counts; the core ACL categories, not the module
ones; delivery, not receiver counts that depend on where PUBLISH landed.

A command every AWS target blocks outright (an unknown command or
subcommand error, as ElastiCache and MemoryDB answer CONFIG and ACL
SETUSER) may succeed on Kythira, or fail with Kythira's own reason: no
client can depend on it either way.

Every other difference must be listed in the expected file, one
`<check>: <reason>` per line (`#` comments), so each place Kythira answers
unlike every AWS server is a decision someone wrote down. A listed check
that now matches is reported too, so the list cannot go stale silently.

Prints a table of every check and exits 1 on an unlisted difference or a
stale entry, 0 otherwise.
"""

import argparse
import json
import pathlib
import sys

SLOTS = 16384


def unwrap(value):
    """merged()'s single distinct per-node value, as that value."""
    if isinstance(value, list) and len(value) == 1 and isinstance(value[0], str):
        try:
            return json.loads(value[0])
        except ValueError:
            return value
    return value


def canonical(value):
    value = unwrap(value)
    if isinstance(value, str) and value.startswith("error:"):
        return value.lower()
    return value


def blocked(value):
    """An answer saying the command is not there at all."""
    v = canonical(value)
    return isinstance(v, str) and v.startswith(("error:err unknown command",
                                               "error:err unknown subcommand"))


def errors(value):
    v = canonical(value)
    return isinstance(v, str) and v.startswith("error:")


def same(a, b):
    return json.dumps(canonical(a), sort_keys=True) == json.dumps(canonical(b), sort_keys=True)


def cluster_info(k, refs):
    if not isinstance(k, dict):
        return "not a CLUSTER INFO answer"
    want = {"cluster_state": "ok", "cluster_slots_assigned": str(SLOTS),
            "cluster_slots_ok": str(SLOTS)}
    bad = {f: k.get(f) for f, v in want.items() if k.get(f) != v}
    return f"expected {want}, got {bad}" if bad else None


def cluster_slots(k, refs):
    if not isinstance(k, dict) or k.get("covered") != SLOTS or not k.get("ranges"):
        return f"slots must cover all {SLOTS} in at least one range"
    return None


def cluster_shards(k, refs):
    if not isinstance(k, dict) or k.get("slots_covered") != SLOTS or not k.get("shards"):
        return f"shards must cover all {SLOTS} slots"
    # Every node field all AWS targets report, Kythira reports too.
    common = None
    for r in refs.values():
        for shard in r.get("node_shapes", []) if isinstance(r, dict) else []:
            for node in shard:
                fields = set(node.get("fields", []))
                common = fields if common is None else common & fields
    mine = None
    for shard in k.get("node_shapes", []):
        for node in shard:
            fields = set(node.get("fields", []))
            mine = fields if mine is None else mine & fields
            if node.get("health") != "online":
                return f"a node is {node.get('health')}, not online"
    # Every AWS endpoint is TLS-only, so it reports tls-port and a hostname
    # where a plaintext cluster reports port (and a hostname only when one
    # is configured, as in Redis).
    missing = sorted((common or set()) - (mine or set()) - {"tls-port", "hostname"})
    if not (mine or set()) & {"port", "tls-port"}:
        missing.append("port or tls-port")
    return f"node fields missing: {missing}" if missing else None


def cluster_nodes(k, refs):
    if not isinstance(k, dict) or k.get("myself") != 1 or k.get("lines", 0) < 1:
        return "CLUSTER NODES must list the nodes with exactly one myself"
    least = min(r.get("min_fields", 8) for r in refs.values() if isinstance(r, dict))
    if k.get("min_fields", 0) < least:
        return f"lines need at least {least} fields, got {k.get('min_fields')}"
    return None


def cluster_moved(k, refs):
    if k in ("error:MOVED", "one shard"):
        return None
    return "a key asked of a node that does not own it must answer -MOVED"


# Categories AWS's bundled modules add (JSON, search, bloom filters), which
# Kythira does not ship.
MODULE_CATEGORIES = {"json", "search", "bloom"}


def acl_cat(k, refs):
    if not isinstance(k, list):
        return "not a category list"
    core = set.intersection(*(set(r) for r in refs.values() if isinstance(r, list)))
    core -= MODULE_CATEGORIES
    missing = sorted(core - set(k))
    return f"missing categories {missing}" if missing else None


def acl_whoami(k, refs):
    return None if isinstance(k, str) and not k.startswith("error:") else "no user name"


def any_count(k, refs):
    # Receiver counts depend on which node a PUBLISH or SUBSCRIBE landed on.
    return None if isinstance(k, list) else "not a list"


def sharded(k, refs):
    if not isinstance(k, dict) or k.get("delivered_in_order") != [True, True]:
        return "both sharded subscribers must get every message in order"
    return None


SHAPE = {
    "cluster.info": cluster_info,
    "cluster.slots": cluster_slots,
    "cluster.shards": cluster_shards,
    "cluster.nodes": cluster_nodes,
    "cluster.moved": cluster_moved,
    "acl.cat": acl_cat,
    "acl.whoami": acl_whoami,
    "pubsub.numsub": any_count,
    "pubsub.publish_counts": any_count,
    "pubsub.sharded": sharded,
}


def read_expected(path):
    expected = {}
    if path:
        for line in pathlib.Path(path).read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                check, _, reason = line.partition(":")
                expected[check.strip()] = reason.strip()
    return expected


def short(value):
    text = json.dumps(value, sort_keys=True)
    text = text if len(text) <= 70 else text[:67] + "..."
    return "`" + text.replace("|", "\\|") + "`"


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("aws_dir")
    ap.add_argument("kythira")
    ap.add_argument("--expected")
    args = ap.parse_args()

    aws = {f.stem: json.loads(f.read_text())
           for f in sorted(pathlib.Path(args.aws_dir).glob("*.json"))}
    if not aws:
        print(f"no AWS answers in {args.aws_dir}", file=sys.stderr)
        return 2
    kythira = json.loads(pathlib.Path(args.kythira).read_text())
    expected = read_expected(args.expected)

    checks = sorted({c for a in aws.values() for c in a} | set(kythira))
    rows, unlisted, stale = [], [], []
    for check in checks:
        refs = {t: unwrap(a[check]) for t, a in aws.items() if check in a}
        step = check.split(".", 1)[0] + ".aborted"
        aborted = step in kythira
        # Targets that skipped it the way Kythira did: never asked (no
        # reader user on serverless), or their step aborted with the same
        # answer.
        absent = [t for t, a in aws.items() if check not in a and
                  (not aborted or (step in a and same(a[step], kythira[step])))]
        if check not in kythira:
            ok = bool(absent)
            verdict = "ok (no answer, like " + ", ".join(absent) + ")" if ok else "missing"
            why = "" if ok else "Kythira gave no answer" + (" (its step aborted)" if aborted else "")
        elif not refs:
            verdict, why = "kythira only", "no AWS target answered it"
        elif check in SHAPE:
            why = SHAPE[check](unwrap(kythira[check]), refs)
            verdict = "differs" if why else "ok (shape)"
        elif len(refs) == len(aws) and all(blocked(v) for v in refs.values()):
            # Every AWS target blocks the command (CONFIG, ACL SETUSER): no
            # client can rely on it there, so whether Kythira serves it or
            # refuses it in its own words is not a difference a client meets.
            verdict, why = "ok (AWS blocks it)", ""
        else:
            like = [t for t, v in refs.items() if same(kythira[check], v)]
            verdict = "ok (" + ", ".join(like) + ")" if like else "differs"
            why = "" if like else "unlike every AWS target"
        bad = verdict in ("differs", "missing")
        if bad and check not in expected:
            unlisted.append(check)
        if not bad and check in expected and verdict != "kythira only":
            stale.append(check)
        note = expected.get(check, why or "")
        rows.append((check, verdict + (" [expected]" if bad and check in expected else ""),
                     short(kythira.get(check)), note))

    print("## Phase 2 checks: Kythira against AWS\n")
    print(f"{len(checks)} checks; {len(unlisted)} unexpected differences, "
          f"{len(stale)} stale expected entries.\n")
    print("| check | verdict | Kythira | note |")
    print("|---|---|---|---|")
    for row in sorted(rows, key=lambda r: (not r[1].startswith(("differs", "missing")), r[0])):
        print("| " + " | ".join(row) + " |")
    print()
    for check in unlisted:
        print(f"UNEXPECTED {check}: Kythira {json.dumps(kythira.get(check))}; AWS "
              + json.dumps({t: a.get(check) for t, a in aws.items()}, sort_keys=True))
    for check in stale:
        print(f"STALE {check}: now answered like AWS; drop it from the expected list")
    return 1 if unlisted or stale else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Replays the operations corpus against a running Kythira cluster over its
API (.kiro/specs/dynamodb-independent-layers/ task 10, CI half): the
recorded answers of tests/data/ops_corpus.jsonl (record.py) checked against
what the cluster answers through whatever layers stand between the client
and the data, the four-way split included.

    replay.py ENDPOINT CORPUS.jsonl

The comparisons are dynamodb_ops_corpus_test's, which replays the same
file through the handlers in process:

  * a refusal must carry the recorded type and message (and a cancelled
    transaction its reasons);
  * a Query the same items in the same order, counts and cursor;
  * a Scan page its counts and whether it has a cursor, ScanAll and
    ScanSegments the multiset of items, BatchGetItem each table's items
    as a multiset;
  * a created, described or updated table its AttributeDefinitions and
    indexes as multisets, without ARNs, counts and sizes;
  * a step marked `divergence` its `kythira` answer when it has one, and
    otherwise it is only run.

A cluster is not the in-process backend, so three things wait that the
in-process test need not:

  * each scenario's tables are created and then waited for until ACTIVE,
    and deleted (and waited for until gone) afterwards, so the next
    scenario can reuse a name;
  * WaitIndexes polls DescribeTable until no index is CREATING, UPDATING
    or DELETING, as the recording did against DynamoDB Local;
  * an index's status is left out of table comparisons (a GSI a step
    creates is ACTIVE at once on DynamoDB Local and CREATING here), and an
    eventually consistent read (any read on a GSI, or a read without
    ConsistentRead) is retried for up to 30 s until it matches: any
    replica may answer one, and a follower can be an entry or two behind
    the write the step before acknowledged.

Signed with SigV4 by the standard library only, with the key in
CORPUS_KEY_ID and CORPUS_SECRET (default the evidence compose file's
EVIDENCE-ops-corpus key).
"""

import datetime
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

KEY_ID = os.environ.get("CORPUS_KEY_ID", "EVIDENCE-ops-corpus")
SECRET = os.environ.get("CORPUS_SECRET", "evidence-secret-not-a-credential")
REGION = "us-east-1"
INDEX_SETTLING = ("CREATING", "UPDATING", "DELETING")


def sign(endpoint, op, body):
    url = urllib.parse.urlsplit(endpoint)
    now = datetime.datetime.now(datetime.timezone.utc)
    stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    headers = {
        "content-type": "application/x-amz-json-1.0",
        "host": url.netloc,
        "x-amz-date": stamp,
        "x-amz-target": "DynamoDB_20120810." + op,
    }
    signed = ";".join(sorted(headers))
    canonical = "\n".join(
        ["POST", url.path or "/", ""]
        + [k + ":" + headers[k] for k in sorted(headers)]
        + ["", signed, hashlib.sha256(body).hexdigest()]
    )
    scope = "%s/%s/dynamodb/aws4_request" % (day, REGION)
    to_sign = "\n".join(
        ["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()]
    )
    key = ("AWS4" + SECRET).encode()
    for part in (day, REGION, "dynamodb", "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    headers["authorization"] = "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (
        KEY_ID,
        scope,
        signed,
        sig,
    )
    return headers


def call(endpoint, op, body):
    """(status, answer); a 500 or a dropped connection is retried a few
    times, since the cluster may be moving a leader."""
    data = json.dumps(body).encode()
    last = None
    for attempt in range(5):
        req = urllib.request.Request(endpoint, data=data, method="POST", headers=sign(endpoint, op, data))
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return 200, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            answer = json.loads(e.read() or b"{}")
            if e.code < 500:
                return e.code, answer
            last = (e.code, answer)
        except OSError as e:
            last = (0, {"__type": "ConnectionError", "message": str(e)})
        time.sleep(0.5 * (attempt + 1))
    return last


def error_of(r):
    e = {"type": str(r.get("__type", "")).split("#")[-1], "message": r.get("message", r.get("Message"))}
    if "CancellationReasons" in r:
        e["reasons"] = r["CancellationReasons"]
    return {"error": e}


def canonical(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"))


def multiset(items):
    return sorted(canonical(x) for x in items)


def ok(endpoint, op, body):
    status, r = call(endpoint, op, body)
    if status != 200:
        raise RuntimeError("%s %s: %d %s" % (op, canonical(body), status, canonical(r)))
    return r


def until(what, seconds, check):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.3)
    raise RuntimeError("timed out waiting for " + what)


def table_state(endpoint, name):
    status, r = call(endpoint, "DescribeTable", {"TableName": name})
    if status != 200:
        return None
    return r["Table"]


def settled(table):
    if table is None or table.get("TableStatus") != "ACTIVE":
        return False
    return all(i.get("IndexStatus") not in INDEX_SETTLING for i in table.get("GlobalSecondaryIndexes", []))


def scan_all(endpoint, body):
    items = []
    body = dict(body)
    for _ in range(10000):
        status, r = call(endpoint, "Scan", body)
        if status != 200:
            return error_of(r)
        items += r.get("Items", [])
        if "LastEvaluatedKey" not in r:
            return {"items": items}
        body["ExclusiveStartKey"] = r["LastEvaluatedKey"]
    raise RuntimeError("scan_all: no end after 10000 pages")


def compare(op, step, want, got):
    if "error" in want or "error" in got:
        return "" if canonical(want) == canonical(got) else "different outcome"
    if "items" in want:
        return "" if multiset(want["items"]) == multiset(got["items"]) else "different items"
    w, g = want["response"], got["response"]
    if op in ("CreateTable", "DescribeTable", "UpdateTable"):
        member = "Table" if op == "DescribeTable" else "TableDescription"

        def indexes(r, kind):
            out = []
            for x in r[member].get(kind, []):
                o = dict(x)
                for drop in ("IndexArn", "IndexSizeBytes", "ItemCount", "IndexStatus", "Backfilling"):
                    o.pop(drop, None)
                if o.get("OnDemandThroughput") == {"MaxReadRequestUnits": -1, "MaxWriteRequestUnits": -1}:
                    del o["OnDemandThroughput"]
                out.append(o)
            return multiset(out)

        if multiset(w[member].get("AttributeDefinitions", [])) != multiset(
            g[member].get("AttributeDefinitions", [])
        ):
            return "different AttributeDefinitions"
        for kind in ("LocalSecondaryIndexes", "GlobalSecondaryIndexes"):
            if indexes(w, kind) != indexes(g, kind):
                return "different " + kind
        return ""
    if op == "Scan":
        if w.get("Count") != g.get("Count") or w.get("ScannedCount") != g.get("ScannedCount"):
            return "different counts"
        if ("LastEvaluatedKey" in w) != ("LastEvaluatedKey" in g):
            return "cursor presence differs"
        if "Limit" not in step["input"] and "Items" in w and multiset(w["Items"]) != multiset(g.get("Items", [])):
            return "different items"
        return ""
    if op == "BatchGetItem":
        wr, gr = w.get("Responses", {}), g.get("Responses", {})
        if set(wr) != set(gr):
            return "different tables in Responses"
        for table, items in wr.items():
            if multiset(items) != multiset(gr[table]):
                return "different items for " + table
        return "" if canonical(w.get("UnprocessedKeys")) == canonical(g.get("UnprocessedKeys")) else (
            "different UnprocessedKeys"
        )
    return "" if canonical(w) == canonical(g) else "different response"


def eventually_consistent(op, inp):
    """Whether any replica, not only the leader, may answer this read."""
    if op in ("Query", "Scan", "ScanAll", "ScanSegments"):
        return "IndexName" in inp or not inp.get("ConsistentRead")
    if op == "GetItem":
        return not inp.get("ConsistentRead")
    if op == "BatchGetItem":
        return any(not keys.get("ConsistentRead") for keys in inp.get("RequestItems", {}).values())
    return False


def run_step(endpoint, st, inp):
    op = st["op"]
    if op == "WaitIndexes":
        until("%s's indexes" % inp["TableName"], 120, lambda: settled(table_state(endpoint, inp["TableName"])))
        return {"response": {}}
    if op == "ScanAll":
        return scan_all(endpoint, inp)
    if op == "ScanSegments":
        items = []
        for seg in range(st["segments"]):
            r = scan_all(endpoint, dict(inp, Segment=seg, TotalSegments=st["segments"]))
            if "error" in r:
                return r
            items += r["items"]
        return {"items": items}
    status, r = call(endpoint, op, inp)
    if status != 200:
        return error_of(r)
    r.pop("ConsumedCapacity", None)
    return {"response": r}


def tables_in(sc):
    names = [t["TableName"] for t in sc["tables"]]
    for st in sc["steps"]:
        if st["op"] == "CreateTable":
            names.append(st["input"]["TableName"])
    return names


def drop(endpoint, names):
    for name in names:
        call(endpoint, "DeleteTable", {"TableName": name})
    for name in names:
        until("%s to go" % name, 120, lambda n=name: table_state(endpoint, n) is None)


def main():
    endpoint, path = sys.argv[1], sys.argv[2]
    scenarios = steps = divergences = mismatches = 0
    for line in open(path):
        if not line.strip():
            continue
        sc = json.loads(line)
        scenarios += 1
        names = tables_in(sc)
        drop(endpoint, names)
        for t in sc["tables"]:
            ok(endpoint, "CreateTable", t)
            until("%s to be ACTIVE" % t["TableName"], 120, lambda n=t["TableName"]: settled(table_state(endpoint, n)))
        for s in sc["setup"]:
            ok(endpoint, s["op"], s["input"])
        previous = {}
        for index, st in enumerate(sc["steps"]):
            op = st["op"]
            inp = dict(st["input"])
            if "continue" in st:
                lek = previous.get("response", {}).get("LastEvaluatedKey")
                if lek is None:
                    raise RuntimeError("%s step %d: no cursor to continue from" % (sc["name"], index))
                inp["ExclusiveStartKey"] = lek
            steps += 1
            want = st["expect"]
            if "divergence" in st:
                divergences += 1
                if "kythira" not in st:
                    previous = run_step(endpoint, st, inp)
                    if op == "CreateTable":
                        until("%s to be ACTIVE" % inp["TableName"], 120,
                              lambda n=inp["TableName"]: settled(table_state(endpoint, n)))
                    continue
                want = st["kythira"]
            got = run_step(endpoint, st, inp)
            why = compare(op, st, want, got)
            # An eventually consistent read may come from a lagging
            # replica: read it again until it agrees.
            if why and eventually_consistent(op, inp):
                deadline = time.monotonic() + 30
                while why and time.monotonic() < deadline:
                    time.sleep(0.5)
                    got = run_step(endpoint, st, inp)
                    why = compare(op, st, want, got)
            if why:
                mismatches += 1
                print("%s step %d %s: %s\n  input: %s\n  local: %s\n  ours:  %s" % (
                    sc["name"], index, op, why, canonical(inp), canonical(want), canonical(got)))
            if op == "CreateTable" and "error" not in got:
                until("%s to be ACTIVE" % inp["TableName"], 120,
                      lambda n=inp["TableName"]: settled(table_state(endpoint, n)))
            previous = got
        drop(endpoint, names)
    print("%d scenarios, %d steps, %d documented divergences, %d mismatches" % (
        scenarios, steps, divergences, mismatches))
    return 1 if mismatches or scenarios < 6 else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""The DynamoDB migration scenario's client (.kiro/specs/
dynamodb-independent-layers/ task 8), driven by run_migration.sh while it
moves the cluster's layers apart and back and kills one node of each.

  wait      until ENDPOINT answers ListTables
  setup     create `orders`: a GSI `by-g` on `g`, a stream of new and old
            images, a counter `ctr` at 0 and accounts acct-a and acct-b
            holding 500 each
  workload  until OUT/stop exists, three threads against the endpoint
            named in OUT/endpoint (re-read before each call, so the script
            moves the clients by rewriting it):
              * puts of unique items, every fifth re-put under
                attribute_not_exists(pk), which must be refused;
              * a counter advanced by compare-and-set;
              * transfers of one unit between the accounts in
                TransactWriteItems, every fifth turn both balances read in
                one TransactGetItems, which must sum to 1000.
            Each call is made once: a refusal or a lost answer is recorded,
            never retried, so an acknowledged write is one the cluster
            owes. OUT/progress holds the count of acknowledged writes;
            OUT/workload.json the outcome when it stops.
  verify    fail unless:
              * every acknowledged put reads back, and no conditional
                re-put and no TransactGetItems broke its guarantee;
              * the counter is at least what was acknowledged and at most
                that plus the calls whose answer was lost;
              * the accounts still sum to 1000;
              * the stream holds each acknowledged put's INSERT exactly
                once, no put twice, and sequence numbers rise in each shard;
              * the GSI converges on the table.
  listening until something accepts connections on HOST:PORT
  admin     one migration admin call (POST /_kythira/dynamodb/v1/admin/OP)
            to a data node, signed with the forward secret over the path
            and body as the nodes sign theirs; prints the answer
  evacuate  start an evacuation on one node and wait until every data node
            reports it done
  store-move  start an in-place move of a node's change log and wait for it
  measure   THREADS clients for SECONDS against ENDPOINT, each putting an
            item under its own key and reading it back strongly
            consistent, then one JSON line: the layout's LABEL, ops/s and
            p50/p90/p99 latency in ms per operation, and errors
            (measure_layers.sh, task 9)

ENDPOINT (wait, setup, verify) is a gateway URL; FORWARD_SECRET is the
cluster's forward secret; ADMIN_SCHEME=https makes the admin calls over TLS
(services/dynamodb/doc/independent-layers.md uses them as the runbook's
tool).
"""

import argparse
import hashlib
import hmac
import json
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.request

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

TABLE = "orders"
INDEX = "by-g"
KEY_ID = "MIGRATION-driver"
SECRET = "migration-secret-not-a-credential"
ADMIN_PREFIX = "/_kythira/dynamodb/v1/admin/"
FORWARD_SECRET = os.environ.get("FORWARD_SECRET", "")
# The admin calls' scheme: http for the plaintext test clusters, https for
# a node serving TLS (the CA from SSL_CERT_FILE, as urllib reads it).
ADMIN_SCHEME = os.environ.get("ADMIN_SCHEME", "http")

# One attempt per call: the driver counts a lost answer as unknown, which
# only holds if botocore never sends the call again. botocore's
# `max_attempts` counts retries after the first, so `max_attempts: 1`
# retried a write answered 500 once, and a write that had taken effect
# came back ConditionalCheckFailed on its own second run.
_config = Config(
    retries={"total_max_attempts": 1, "mode": "standard"},
    connect_timeout=2,
    read_timeout=15,
)
_clients = {}
_clients_lock = threading.Lock()


def client(endpoint, service="dynamodb"):
    with _clients_lock:
        key = (service, endpoint, threading.get_ident())
        if key not in _clients:
            _clients[key] = boto3.client(
                service,
                endpoint_url=endpoint,
                region_name="us-east-1",
                aws_access_key_id=KEY_ID,
                aws_secret_access_key=SECRET,
                config=_config,
            )
        return _clients[key]


def retry(endpoint, call, service="dynamodb", seconds=120, accept=()):
    """call(client) until it answers, or `seconds` pass. A refusal named in
    `accept` is an answer, returned as its code."""
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            return call(client(endpoint, service))
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in accept:
                return code
            last = e
        except BotoCoreError as e:
            last = e
        time.sleep(0.3)
    raise TimeoutError("%s never answered: %s" % (endpoint, last))


def endpoint_arg():
    return os.environ.get("ENDPOINT", "http://ddb-1:8000")


def cmd_wait(args):
    retry(endpoint_arg(), lambda c: c.list_tables(), seconds=args.seconds)
    print("%s answers" % endpoint_arg())


def cmd_setup(_args):
    ep = endpoint_arg()
    retry(
        ep,
        lambda c: c.create_table(
            TableName=TABLE,
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "g", "AttributeType": "S"},
            ],
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": INDEX,
                    "KeySchema": [{"AttributeName": "g", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                }
            ],
            BillingMode="PAY_PER_REQUEST",
            StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"},
        ),
        accept=("ResourceInUseException",),
    )
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        d = retry(ep, lambda c: c.describe_table(TableName=TABLE))["Table"]
        if d["TableStatus"] == "ACTIVE" and all(
            g["IndexStatus"] == "ACTIVE" for g in d.get("GlobalSecondaryIndexes", [])
        ):
            break
        time.sleep(0.5)
    else:
        raise TimeoutError("the table did not become ACTIVE")
    for pk, attr, value in (("ctr", "v", "0"), ("acct-a", "bal", "500"), ("acct-b", "bal", "500")):
        retry(
            ep,
            lambda c, pk=pk, attr=attr, value=value: c.put_item(
                TableName=TABLE, Item={"pk": {"S": pk}, attr: {"N": value}}
            ),
        )
    print("table %s is ACTIVE and seeded" % TABLE)


class Workload:
    def __init__(self, out):
        self.out = out
        self.lock = threading.Lock()
        self.acked = []
        self.unknown = []
        self.condition_violations = 0
        self.advanced = 0
        self.counter_unknown = 0
        # Each counter step: wall time, the value it moved from, outcome
        # (ok, unknown or the refusal's code) and where it was sent, so a
        # step the stream shows but the client was refused can be traced.
        self.counter_steps = []
        # The endpoint of this thread's last call.
        self.tl = threading.local()
        self.transfers = 0
        self.sum_reads = 0
        self.sum_violations = 0
        self.errors = {}

    def stopping(self):
        return os.path.exists(os.path.join(self.out, "stop"))

    def endpoint(self):
        try:
            with open(os.path.join(self.out, "endpoint"), encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            return endpoint_arg()

    def once(self, op, **kw):
        """One call: (answer, None), or (None, code) for a refusal, or
        (None, None) when the answer was lost."""
        ep = self.endpoint()
        self.tl.endpoint = ep
        try:
            return getattr(client(ep), op)(**kw), None
        except ClientError as e:
            code = e.response["Error"]["Code"]
            status = e.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
            with self.lock:
                self.errors[code] = self.errors.get(code, 0) + 1
            return None, (None if status >= 500 else code)
        except BotoCoreError as e:
            with self.lock:
                name = type(e).__name__
                self.errors[name] = self.errors.get(name, 0) + 1
            return None, None

    def progress(self):
        with self.lock:
            return len(self.acked) + self.advanced + self.transfers

    def puts(self):
        k = 0
        while not self.stopping():
            key = "s-%d" % k
            item = {"pk": {"S": key}, "g": {"S": "g%d" % (k % 4)}, "v": {"N": str(k)}}
            a, code = self.once("put_item", TableName=TABLE, Item=item)
            with self.lock:
                if a is not None:
                    self.acked.append(key)
                elif code is None:
                    self.unknown.append(key)
            if a is not None and k % 5 == 0:
                again, _ = self.once(
                    "put_item",
                    TableName=TABLE,
                    Item=item,
                    ConditionExpression="attribute_not_exists(pk)",
                )
                if again is not None:
                    with self.lock:
                        self.condition_violations += 1
            k += 1
            time.sleep(0.02)

    def read_counter(self):
        a, _ = self.once("get_item", TableName=TABLE, ConsistentRead=True, Key={"pk": {"S": "ctr"}})
        if a is not None and "Item" in a:
            return int(a["Item"]["v"]["N"])
        return None

    def counter(self):
        seen = self.read_counter()
        while not self.stopping():
            if seen is None:
                time.sleep(0.05)
                seen = self.read_counter()
                continue
            a, code = self.once(
                "update_item",
                TableName=TABLE,
                Key={"pk": {"S": "ctr"}},
                UpdateExpression="SET v = :n",
                ConditionExpression="v = :s",
                ExpressionAttributeValues={":n": {"N": str(seen + 1)}, ":s": {"N": str(seen)}},
            )
            with self.lock:
                self.counter_steps.append(
                    [
                        time.time(),
                        seen,
                        "ok" if a is not None else (code or "unknown"),
                        self.tl.endpoint,
                    ]
                )
            if a is not None:
                seen += 1
                with self.lock:
                    self.advanced += 1
            elif code is None:
                with self.lock:
                    self.counter_unknown += 1
                seen = self.read_counter()
            elif code == "ConditionalCheckFailedException":
                seen = self.read_counter()
            time.sleep(0.02)

    def transfer(self):
        k = 0
        one = {":one": {"N": "1"}}
        while not self.stopping():
            src, dst = ("acct-a", "acct-b") if k % 2 == 0 else ("acct-b", "acct-a")
            a, _ = self.once(
                "transact_write_items",
                TransactItems=[
                    {
                        "Update": {
                            "TableName": TABLE,
                            "Key": {"pk": {"S": src}},
                            "UpdateExpression": "SET bal = bal - :one",
                            "ConditionExpression": "bal >= :one",
                            "ExpressionAttributeValues": one,
                        }
                    },
                    {
                        "Update": {
                            "TableName": TABLE,
                            "Key": {"pk": {"S": dst}},
                            "UpdateExpression": "SET bal = bal + :one",
                            "ExpressionAttributeValues": one,
                        }
                    },
                ],
            )
            if a is not None:
                with self.lock:
                    self.transfers += 1
            if k % 5 == 0:
                r, _ = self.once(
                    "transact_get_items",
                    TransactItems=[
                        {"Get": {"TableName": TABLE, "Key": {"pk": {"S": "acct-a"}}}},
                        {"Get": {"TableName": TABLE, "Key": {"pk": {"S": "acct-b"}}}},
                    ],
                )
                if r is not None:
                    total = sum(int(x["Item"]["bal"]["N"]) for x in r["Responses"])
                    with self.lock:
                        self.sum_reads += 1
                        if total != 1000:
                            self.sum_violations += 1
            k += 1
            time.sleep(0.02)

    def report_progress(self):
        path = os.path.join(self.out, "progress")
        while not self.stopping():
            with open(path + ".tmp", "w", encoding="utf-8") as f:
                f.write("%d\n" % self.progress())
            os.replace(path + ".tmp", path)
            time.sleep(0.5)

    def run(self):
        threads = [
            threading.Thread(target=t)
            for t in (self.puts, self.counter, self.transfer, self.report_progress)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        with self.lock:
            outcome = {
                "acked": self.acked,
                "unknown": self.unknown,
                "condition_violations": self.condition_violations,
                "advanced": self.advanced,
                "counter_unknown": self.counter_unknown,
                "counter_steps": self.counter_steps,
                "transfers": self.transfers,
                "sum_reads": self.sum_reads,
                "sum_violations": self.sum_violations,
                "errors": self.errors,
            }
        with open(os.path.join(self.out, "workload.json"), "w", encoding="utf-8") as f:
            json.dump(outcome, f)
        print(
            "workload: %d puts acknowledged, %d unknown; counter %d advanced, %d unknown; "
            "%d transfers, %d balance reads; refusals %s"
            % (
                len(outcome["acked"]),
                len(outcome["unknown"]),
                outcome["advanced"],
                outcome["counter_unknown"],
                outcome["transfers"],
                outcome["sum_reads"],
                json.dumps(outcome["errors"], sort_keys=True),
            )
        )


def cmd_workload(args):
    for name in ("stop", "progress", "workload.json"):
        try:
            os.remove(os.path.join(args.out, name))
        except OSError:
            pass
    Workload(args.out).run()


def scan_count(ep, **kw):
    n, start = 0, None
    while True:
        if start:
            kw["ExclusiveStartKey"] = start
        page = retry(ep, lambda c: c.scan(TableName=TABLE, Select="COUNT", **kw))
        n += page["Count"]
        start = page.get("LastEvaluatedKey")
        if not start:
            return n


def seq_key(seq):
    return (len(seq), seq)


def read_stream(ep):
    arn = retry(ep, lambda c: c.describe_table(TableName=TABLE))["Table"]["LatestStreamArn"]
    shards, start = [], None
    while True:
        kw = {"StreamArn": arn}
        if start:
            kw["ExclusiveStartShardId"] = start
        d = retry(ep, lambda c, kw=kw: c.describe_stream(**kw), "dynamodbstreams")[
            "StreamDescription"
        ]
        shards += d["Shards"]
        start = d.get("LastEvaluatedShardId")
        if not start:
            break
    records = []
    for shard in shards:
        it = retry(
            ep,
            lambda c, s=shard: c.get_shard_iterator(
                StreamArn=arn, ShardId=s["ShardId"], ShardIteratorType="TRIM_HORIZON"
            ),
            "dynamodbstreams",
        )["ShardIterator"]
        empty = 0
        while it and empty < 3:
            page = retry(
                ep, lambda c, i=it: c.get_records(ShardIterator=i, Limit=1000), "dynamodbstreams"
            )
            records += [dict(r, shard=shard["ShardId"]) for r in page["Records"]]
            empty = 0 if page["Records"] else empty + 1
            it = page.get("NextShardIterator")
    return shards, records


def explain_counter(w, records):
    """Prints each counter value the stream shows the table taking that no
    acknowledged or unknown step aimed at, with the client's steps around
    it: where a step was refused although it took effect."""
    steps = w.get("counter_steps", [])
    aimed = {s[1] + 1 for s in steps if s[2] in ("ok", "unknown")}
    for r in records:
        d = r["dynamodb"]
        if d["Keys"]["pk"]["S"] != "ctr" or "NewImage" not in d:
            continue
        new = int(d["NewImage"]["v"]["N"])
        if new in aimed or new == 0:
            continue
        near = [s for s in steps if s[1] in (new - 1, new)]
        print(
            "counter took %d (stream %s, %s) with no step aiming at it; steps: %s"
            % (new, d["SequenceNumber"], d.get("ApproximateCreationDateTime"), near)
        )


def cmd_verify(args):
    ep = endpoint_arg()
    with open(os.path.join(args.out, "workload.json"), encoding="utf-8") as f:
        w = json.load(f)
    problems = []
    acked = w["acked"]
    if len(acked) <= 20 or w["advanced"] <= 5 or w["transfers"] <= 5:
        problems.append(
            "the workload barely ran: %d puts, %d counter steps, %d transfers"
            % (len(acked), w["advanced"], w["transfers"])
        )

    lost = []
    for key in acked:
        got = retry(
            ep,
            lambda c, k=key: c.get_item(TableName=TABLE, ConsistentRead=True, Key={"pk": {"S": k}}),
        )
        if "Item" not in got:
            lost.append(key)
    if lost:
        problems.append("%d acknowledged puts lost, e.g. %s" % (len(lost), lost[:10]))
    if w["condition_violations"]:
        problems.append("%d conditional re-puts were accepted" % w["condition_violations"])

    ctr = retry(
        ep, lambda c: c.get_item(TableName=TABLE, ConsistentRead=True, Key={"pk": {"S": "ctr"}})
    )
    v = int(ctr["Item"]["v"]["N"])
    if not w["advanced"] <= v <= w["advanced"] + w["counter_unknown"]:
        problems.append(
            "the counter is %d after %d acknowledged and %d unknown steps"
            % (v, w["advanced"], w["counter_unknown"])
        )

    if w["sum_reads"] == 0:
        problems.append("no TransactGetItems of the balances was answered")
    if w["sum_violations"]:
        problems.append(
            "%d TransactGetItems saw balances not summing to 1000" % w["sum_violations"]
        )
    total = 0
    for key in ("acct-a", "acct-b"):
        got = retry(
            ep,
            lambda c, k=key: c.get_item(TableName=TABLE, ConsistentRead=True, Key={"pk": {"S": k}}),
        )
        total += int(got["Item"]["bal"]["N"])
    if total != 1000:
        problems.append("the balances sum to %d" % total)

    shards, records = read_stream(ep)
    if not w["advanced"] <= v <= w["advanced"] + w["counter_unknown"]:
        explain_counter(w, records)
    last, inserts = {}, {}
    disordered = 0
    for r in records:
        seq = r["dynamodb"]["SequenceNumber"]
        prev = last.get(r["shard"])
        if prev is not None and seq_key(seq) <= seq_key(prev):
            disordered += 1
        last[r["shard"]] = seq
        key = r["dynamodb"]["Keys"]["pk"]["S"]
        if key.startswith("s-") and r["eventName"] == "INSERT":
            inserts[key] = inserts.get(key, 0) + 1
    if disordered:
        problems.append("%d stream records out of order in their shard" % disordered)
    missing = [k for k in acked if inserts.get(k, 0) != 1]
    if missing:
        problems.append(
            "%d acknowledged puts not in the stream exactly once, e.g. %s"
            % (len(missing), [(k, inserts.get(k, 0)) for k in missing[:10]])
        )
    twice = sorted(k for k, n in inserts.items() if n > 1)
    if twice:
        problems.append("%d puts inserted twice in the stream, e.g. %s" % (len(twice), twice[:10]))

    base = scan_count(ep, ConsistentRead=True, FilterExpression="attribute_exists(g)")
    deadline = time.monotonic() + 120
    indexed = -1
    while time.monotonic() < deadline:
        indexed = scan_count(ep, IndexName=INDEX)
        if indexed == base:
            break
        time.sleep(1)
    if indexed != base:
        problems.append("the GSI holds %d entries for %d items" % (indexed, base))
    if base < len(acked):
        problems.append("the table holds %d items for %d acknowledged puts" % (base, len(acked)))

    print(
        "%d puts acknowledged, %d unknown; counter %d (%d acknowledged, %d unknown); "
        "%d transfers; %d stream records in %d shards; %d items, %d GSI entries"
        % (
            len(acked),
            len(w["unknown"]),
            v,
            w["advanced"],
            w["counter_unknown"],
            w["transfers"],
            len(records),
            len(shards),
            base,
            indexed,
        )
    )
    for p in problems:
        print("FAIL " + p, file=sys.stderr)
    if not problems:
        print("dynamodb migration: every check passed")
    return 1 if problems else 0


def admin(node, op, body, timeout=20):
    """(status, body) of one admin call to `node` (host:port); status 0 when
    it was not reached."""
    path = ADMIN_PREFIX + op
    data = body.encode()
    now = str(int(time.time() * 1000))
    mac = hmac.new(
        FORWARD_SECRET.encode(), (now + "\n" + path + "\n").encode() + data, hashlib.sha256
    ).hexdigest()
    req = urllib.request.Request(
        "%s://%s%s" % (ADMIN_SCHEME, node, path),
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Kythira-Forward-Time": now,
            "X-Kythira-Forward-Mac": mac,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except (urllib.error.URLError, OSError) as e:
        return 0, str(e)


def cmd_listening(args):
    """Waits until something accepts connections on host:port."""
    host, port = args.node.rsplit(":", 1)
    deadline = time.monotonic() + args.seconds
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, int(port)), timeout=2):
                print("%s is listening" % args.node)
                return 0
        except OSError:
            time.sleep(0.5)
    print("%s never listened" % args.node, file=sys.stderr)
    return 1


def cmd_admin(args):
    status, body = admin(args.node, args.op, args.body)
    print(body)
    return 0 if status == args.want else 1


def until(what, seconds, check):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        ok, last = check()
        if ok:
            return last
        time.sleep(0.5)
    raise TimeoutError("%s: %s" % (what, last))


def started(node, op, body):
    """Starts admin job `op` on `node`, retrying until it is taken (202)."""

    def taken():
        status, answer = admin(node, op, body)
        return status == 202, answer

    return until("%s on %s was not taken" % (op, node), 60, taken)


def cmd_evacuate(args):
    print("evacuate %s: %s" % (args.body, started(args.node, "evacuate", args.body)))

    def done():
        s, b = admin(args.node, "evacuate/status", "{}")
        try:
            return s == 200 and json.loads(b).get("done") is True, b
        except ValueError:
            return False, b

    print("evacuated: %s" % until("the evacuation never finished", args.seconds, done))


def cmd_store_move(args):
    started(args.node, "store-move", args.body)

    def finished():
        s, b = admin(args.node, "store-move/status", "{}")
        try:
            return s == 200 and json.loads(b).get("state") not in ("running", None), b
        except ValueError:
            return False, b

    report = until("the store move never finished", args.seconds, finished)
    print("store-move %s: %s" % (args.body, report))
    return 0 if json.loads(report).get("state") == "done" else 1


def percentile(sorted_ms, q):
    if not sorted_ms:
        return None
    i = min(len(sorted_ms) - 1, int(round(q * (len(sorted_ms) - 1))))
    return round(sorted_ms[i], 2)


def cmd_measure(args):
    ep = endpoint_arg()
    # Each thread warms its own connection first, so the first calls'
    # handshakes do not count.
    lat = {"put": [], "get": []}
    errors = {"put": 0, "get": 0}
    lock = threading.Lock()
    start = threading.Barrier(args.threads + 1)
    stop_at = [0.0]

    def run(n):
        c = client(ep)
        try:
            retry(ep, lambda c: c.describe_table(TableName=TABLE), seconds=60)
        finally:
            start.wait()
        mine = {"put": [], "get": []}
        bad = {"put": 0, "get": 0}
        i = 0
        while time.monotonic() < stop_at[0]:
            key = {"pk": {"S": "bench-%d-%d" % (n, i % 1000)}}
            for op in ("put", "get"):
                t = time.perf_counter()
                try:
                    if op == "put":
                        c.put_item(
                            TableName=TABLE,
                            Item=dict(key, g={"S": "bench"}, n={"N": str(i)}),
                        )
                    else:
                        c.get_item(TableName=TABLE, Key=key, ConsistentRead=True)
                    mine[op].append((time.perf_counter() - t) * 1000)
                except (ClientError, BotoCoreError):
                    bad[op] += 1
            i += 1
        with lock:
            for op in lat:
                lat[op].extend(mine[op])
                errors[op] += bad[op]

    threads = [threading.Thread(target=run, args=(n,)) for n in range(args.threads)]
    for t in threads:
        t.start()
    stop_at[0] = time.monotonic() + args.seconds
    start.wait()
    began = time.monotonic()
    for t in threads:
        t.join()
    elapsed = time.monotonic() - began
    row = {"label": args.label, "threads": args.threads, "seconds": round(elapsed, 1)}
    for op, ms in lat.items():
        ms.sort()
        row[op] = {
            "ops_per_s": round(len(ms) / elapsed, 1),
            "p50_ms": percentile(ms, 0.50),
            "p90_ms": percentile(ms, 0.90),
            "p99_ms": percentile(ms, 0.99),
            "errors": errors[op],
        }
    print(json.dumps(row))
    return 0 if all(e == 0 for e in errors.values()) else 1


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("wait")
    s.add_argument("--seconds", type=float, default=120)
    sub.add_parser("setup")
    for name in ("workload", "verify"):
        s = sub.add_parser(name)
        s.add_argument("--out", required=True)
    s = sub.add_parser("listening")
    s.add_argument("node")
    s.add_argument("--seconds", type=float, default=90)
    s = sub.add_parser("admin")
    s.add_argument("node")
    s.add_argument("op")
    s.add_argument("body", nargs="?", default="{}")
    s.add_argument("--want", type=int, default=200)
    for name in ("evacuate", "store-move"):
        s = sub.add_parser(name)
        s.add_argument("node")
        s.add_argument("body")
        s.add_argument("--seconds", type=float, default=300)
    s = sub.add_parser("measure")
    s.add_argument("label")
    s.add_argument("--threads", type=int, default=8)
    s.add_argument("--seconds", type=float, default=20)
    args = p.parse_args()
    return {
        "wait": cmd_wait,
        "setup": cmd_setup,
        "workload": cmd_workload,
        "verify": cmd_verify,
        "listening": cmd_listening,
        "admin": cmd_admin,
        "evacuate": cmd_evacuate,
        "store-move": cmd_store_move,
        "measure": cmd_measure,
    }[args.cmd](args) or 0


if __name__ == "__main__":
    sys.exit(main())

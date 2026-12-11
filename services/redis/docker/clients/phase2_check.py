#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Phase 2 interop checks (.kiro/specs/redis-general-data-types/ Requirement
36): the same scripts, function library, pub/sub fan-out, keyspace
notifications, ACL probes and cluster topology questions against one
endpoint, each answer reduced to a comparable form and written as JSON.

The AWS interop bundle runs it in the VPC against ElastiCache (serverless
and cluster-mode) and MemoryDB; the same file run against Kythira gives the
other side of the comparison (aws_helpers.py compare-phase2 puts them in one
table). Nothing here knows which server it talks to.

    phase2_check.py --host H --port P --user U --password-env VAR --out FILE
                    [--tls] [--cluster] [--reader-user R]

--cluster uses redis-py's cluster client (every AWS endpoint is clustered).
--reader-user names a user whose access string is `~ro:* -@all +@read`
plus connection commands (run.sh makes one on the cluster-mode cache and on
MemoryDB); it shares the password. Errors are kept as `error:<CODE>`, the
first word of the reply, since messages differ between servers by design.
"""

import argparse
import json
import os
import pathlib
import re
import sys
import time

import redis
from redis.cluster import RedisCluster

TAG = "{p2}"
LIBRARY = pathlib.Path(__file__).with_name("interop-library.lua").read_text()

# Scripts EVAL runs. Keys are all in slot TAG unless the name says otherwise.
SCRIPTS = {
    "conversions": ("return {1, 'two', 3.99, true, false, 'after-false'}", []),
    "status_reply": ("return redis.status_reply('FINE')", []),
    "error_reply": ("return redis.error_reply('INTEROP custom')", []),
    "nested": ("return {1, {2, {3, 'x'}}, {}}", []),
    "call_wrong_type": (
        "redis.call('SET', KEYS[1], 'plain') return redis.call('LPUSH', KEYS[1], 'x')",
        [TAG + "wt"],
    ),
    "pcall_wrong_type": (
        "redis.call('SET', KEYS[1], 'plain') "
        "local r = redis.pcall('LPUSH', KEYS[1], 'x') "
        "return {type(r), r['err'] and string.sub(r['err'], 1, 9) or 'none'}",
        [TAG + "wt"],
    ),
    "multi_key": (
        "redis.call('MSET', KEYS[1], ARGV[1], KEYS[2], ARGV[2]) "
        "return redis.call('MGET', KEYS[1], KEYS[2])",
        [TAG + "a", TAG + "b"],
    ),
    "unknown_command": ("return redis.call('NOSUCHCOMMAND')", []),
    "sha1hex": ("return redis.sha1hex('kythira')", []),
    "cjson": ("return cjson.encode(cjson.decode('[1,2,3]'))", []),
    "no_writes_flag": ("#!lua flags=no-writes\nreturn redis.call('SET', KEYS[1], 'x')",
                       [TAG + "nw"]),
    "integer_float": ("return tonumber(ARGV[1]) * 2", []),
}
SCRIPT_ARGS = {"multi_key": ["one", "two"], "integer_float": ["21"]}


def normal(value):
    """A reply in a form that compares across servers and survives JSON."""
    if isinstance(value, bytes):
        return value.decode("utf-8", "backslashreplace")
    if isinstance(value, (list, tuple)):
        return [normal(v) for v in value]
    if isinstance(value, dict):
        return {str(normal(k)): normal(v) for k, v in sorted(value.items(), key=lambda i: str(i[0]))}
    if isinstance(value, set):
        return sorted(normal(v) for v in value)
    return value


def merged(value):
    """A cluster client's per-node answers as their distinct values."""
    if isinstance(value, dict) and value and all(":" in str(k) for k in value):
        return sorted({json.dumps(v, sort_keys=True) for v in value.values()})
    return value


def error_code(exc):
    """`error:<CODE>`; for a plain ERR, its first words as well."""
    text = str(exc).strip()
    words = text.split()
    code = getattr(exc, "status_code", None)  # redis-py strips a known code
    if not code and words and re.fullmatch(r"[A-Z][A-Z_-]+", words[0]):
        code, words = words[0], words[1:]
    if code:
        return "error:" + code + (" " + " ".join(words[:4]) if code == "ERR" else "")
    if isinstance(exc, redis.exceptions.ResponseError):
        return "error:ERR " + " ".join(words[:4])
    # Not a server reply (a client-side failure): the type is the answer,
    # and the message goes to the log, where it says what broke.
    print(f"{type(exc).__name__}: {text}", file=sys.stderr)
    return "error:" + type(exc).__name__


class Checker:
    def __init__(self, args, password):
        self.args = args
        self.password = password
        self.results = {}

    def connect(self, user=None, node=None):
        """The endpoint, or with `node` one cluster node by itself (no
        redirects followed, no CLUSTER SLOTS needed)."""
        common = dict(host=node.host if node else self.args.host,
                      port=node.port if node else self.args.port,
                      username=user or self.args.user, password=self.password,
                      ssl=self.args.tls, decode_responses=True, socket_timeout=10)
        if self.args.cluster and node is None:
            return RedisCluster(**common)
        return redis.Redis(**common)

    def record(self, name, fn):
        try:
            self.results[name] = merged(normal(fn()))
        except Exception as exc:  # each check stands alone
            self.results[name] = error_code(exc)

    # ── scripts ────────────────────────────────────────────────────────────
    def scripts(self, r):
        for name, (body, keys) in SCRIPTS.items():
            argv = SCRIPT_ARGS.get(name, [])
            self.record(f"eval.{name}", lambda b=body, k=keys, a=argv:
                        r.eval(b, len(k), *k, *a))
        sha = r.script_load(SCRIPTS["multi_key"][0])
        self.results["script.load_sha"] = sha
        self.record("evalsha.multi_key",
                    lambda: r.evalsha(sha, 2, TAG + "a", TAG + "b", "three", "four"))
        self.record("script.exists", lambda: r.script_exists(sha, "0" * 40))
        self.record("evalsha.unknown", lambda: r.evalsha("0" * 40, 0))
        self.record("eval_ro.write", lambda: r.eval_ro(
            "return redis.call('SET', KEYS[1], 'x')", 1, TAG + "ro"))
        self.record("eval_ro.read", lambda: r.eval_ro(
            "return redis.call('GET', KEYS[1])", 1, TAG + "a"))
        if self.args.cluster:
            # Sent to a node directly: the cluster client refuses it unsent.
            direct = self.connect(node=r.get_random_node())
            self.record("eval.cross_slot", lambda: direct.eval(
                "return redis.call('MGET', KEYS[1], KEYS[2])", 2, "{x}1", "{y}2"))
            direct.close()

    # ── functions ──────────────────────────────────────────────────────────
    def functions(self, r):
        self.record("function.load", lambda: r.function_load(LIBRARY, replace=True))
        self.record("function.load_again", lambda: r.function_load(LIBRARY))
        k = TAG + "fn"
        self.record("fcall.kv_set", lambda: r.fcall("kv_set", 1, k, "v1"))
        self.record("fcall_ro.kv_get", lambda: r.fcall_ro("kv_get", 1, k))
        self.record("fcall_ro.kv_set", lambda: r.fcall_ro("kv_set", 1, k, "v2"))
        self.record("fcall.counter", lambda: [r.fcall("counter", 1, TAG + "n", "5"),
                                              r.fcall("counter", 1, TAG + "n", "-2")])
        self.record("fcall.hash_fill", lambda: r.fcall("hash_fill", 1, TAG + "h",
                                                       "f1", "a", "f2", "b", "f1", "c"))
        self.record("fcall.conversions", lambda: r.fcall("conversions", 0))
        self.record("fcall.fails", lambda: r.fcall("fails", 0))
        self.record("fcall.wrong_type", lambda: r.fcall("wrong_type", 1, TAG + "wt2"))
        self.record("fcall.unknown", lambda: r.fcall("no_such_function", 0))

        def listing():
            libs = r.function_list(library="kythira_interop")
            if isinstance(libs, dict):  # the cluster client answers per node
                libs = next(iter(libs.values()))
            out = []
            for lib in libs:
                lib = dict(zip(lib[::2], lib[1::2])) if isinstance(lib, list) else lib
                fns = []
                for f in lib.get("functions", []):
                    f = dict(zip(f[::2], f[1::2])) if isinstance(f, list) else f
                    fns.append([f.get("name"), sorted(f.get("flags") or [])])
                out.append({"library_name": lib.get("library_name"),
                            "engine": lib.get("engine"), "functions": sorted(fns)})
            return out

        self.record("function.list", listing)
        self.record("function.delete", lambda: r.function_delete("kythira_interop"))
        self.record("fcall.after_delete", lambda: r.fcall("kv_get", 1, k))

    # ── pub/sub fan-out ────────────────────────────────────────────────────
    def pubsub(self, r):
        nodes = r.get_nodes() if self.args.cluster else [None]
        subscribers = []
        for i in range(3):
            node = nodes[i % len(nodes)]
            p = r.pubsub(node=node) if node is not None else r.pubsub()
            if i == 2:
                p.psubscribe("fan*")
            else:
                p.subscribe("fanout")
            subscribers.append(p)
        for p in subscribers:  # the subscribe confirmations
            p.get_message(timeout=2)
        time.sleep(0.5)
        self.record("pubsub.numsub", lambda: r.pubsub_numsub("fanout"))
        count = 50
        published = set()
        for i in range(count):
            published.add(r.publish("fanout", f"m{i}"))
        received = []
        for p in subscribers:
            got = []
            deadline = time.time() + 5
            while len(got) < count and time.time() < deadline:
                m = p.get_message(timeout=0.5)
                if m and m["type"] in ("message", "pmessage"):
                    got.append(m["data"])
            received.append({"count": len(got),
                             "in_order": got == [f"m{i}" for i in range(len(got))]})
            p.close()
        # PUBLISH counts receivers on the node it lands on, so in a cluster
        # the answers vary; what is compared is that everyone got everything.
        self.results["pubsub.fanout"] = received
        self.results["pubsub.publish_counts"] = sorted(published)

        def sharded():
            channel = TAG + "shard"
            subs = []
            for _ in range(2):
                p = r.pubsub()
                p.ssubscribe(channel)
                subs.append(p)
            for p in subs:
                (p.get_sharded_message if self.args.cluster else p.get_message)(timeout=2)
            time.sleep(0.5)
            counts = [r.spublish(channel, f"s{i}") for i in range(10)]
            out = []
            for p in subs:
                got = []
                deadline = time.time() + 5
                while len(got) < 10 and time.time() < deadline:
                    m = (p.get_sharded_message if self.args.cluster else p.get_message)(
                        timeout=0.5)
                    if m and m["type"] == "smessage":
                        got.append(m["data"])
                out.append(got == [f"s{i}" for i in range(10)])
                p.close()
            return {"spublish": sorted(set(counts)), "delivered_in_order": out}

        self.record("pubsub.sharded", sharded)

    # ── keyspace notifications ─────────────────────────────────────────────
    def notifications(self, r):
        self.record("notify.config_get", lambda: r.config_get("notify-keyspace-events"))
        if self.args.cluster:
            self.record("notify.config_set", lambda: r.config_set(
                "notify-keyspace-events", "KEA", target_nodes=RedisCluster.ALL_NODES))
        else:
            self.record("notify.config_set", lambda: r.config_set("notify-keyspace-events",
                                                                  "KEA"))
        key = TAG + "notify"

        def events():
            node = r.get_node_from_key(key) if self.args.cluster else None
            p = r.pubsub(node=node) if node is not None else r.pubsub()
            p.psubscribe("__keyevent@0__:*")
            p.get_message(timeout=2)
            time.sleep(0.3)
            r.set(key, "1")
            r.expire(key, 100)
            r.delete(key)
            got = []
            deadline = time.time() + 3
            while len(got) < 3 and time.time() < deadline:
                m = p.get_message(timeout=0.5)
                if m and m["type"] == "pmessage":
                    got.append([m["channel"], m["data"]])
            p.close()
            return got

        self.record("notify.events", events)

    # ── ACL ────────────────────────────────────────────────────────────────
    def acl(self, r):
        self.record("acl.whoami", r.acl_whoami)
        self.record("acl.cat", lambda: sorted(r.acl_cat()))
        self.record("acl.cat_pubsub", lambda: sorted(r.acl_cat("pubsub")))
        self.record("acl.setuser", lambda: r.acl_setuser("kythira-probe", enabled=False))
        self.record("acl.deluser", lambda: r.acl_deluser("kythira-probe"))
        self.record("acl.dryrun", lambda: r.execute_command(
            "ACL", "DRYRUN", self.args.user, "GET", "x"))
        if not self.args.reader_user:
            return
        # The reader may not run CLUSTER SLOTS, so it talks to the node that
        # holds slot TAG directly.
        node = r.get_node_from_key(TAG) if self.args.cluster else None
        reader = self.connect(self.args.reader_user, node)
        self.record("acl.reader.whoami", reader.acl_whoami)
        self.record("acl.reader.get_allowed", lambda: reader.get("ro:" + TAG + "x"))
        self.record("acl.reader.set_allowed_key", lambda: reader.set("ro:" + TAG + "x", "1"))
        self.record("acl.reader.get_other_key", lambda: reader.get(TAG + "other"))
        self.record("acl.reader.publish", lambda: reader.publish("fanout", "x"))
        self.record("acl.reader.eval", lambda: reader.eval("return 1", 0))
        reader.close()

    # ── cluster topology ───────────────────────────────────────────────────
    def topology(self, r):
        node = r.get_random_node() if self.args.cluster else None

        def on_node(*cmd):
            if node is not None:
                return r.execute_command(*cmd, target_nodes=node)
            return r.execute_command(*cmd)

        def info():
            raw = on_node("CLUSTER", "INFO")
            fields = dict(line.split(":", 1) for line in str(raw).split() if ":" in line)
            return {k: fields.get(k) for k in ("cluster_state",
                                                "cluster_slots_assigned", "cluster_slots_ok",
                                                "cluster_size", "cluster_known_nodes")}

        def shards():
            raw = on_node("CLUSTER", "SHARDS")
            out = []
            for s in raw:
                s = dict(zip(s[::2], s[1::2])) if isinstance(s, list) else s
                slots = [int(x) for x in s.get("slots", [])]
                nodes = []
                for n in s.get("nodes", []):
                    n = dict(zip(n[::2], n[1::2])) if isinstance(n, list) else n
                    nodes.append({"role": n.get("role"), "health": n.get("health"),
                                  "fields": sorted(n.keys())})
                out.append({"slots": slots, "nodes": sorted(nodes, key=lambda x: x["role"])})
            out.sort(key=lambda x: x["slots"][:1])
            covered = sum(b - a + 1 for s in out for a, b in zip(s["slots"][::2],
                                                                   s["slots"][1::2]))
            return {"shards": len(out), "slots_covered": covered,
                    "node_shapes": [s["nodes"] for s in out]}

        def slots():
            raw = on_node("CLUSTER", "SLOTS")
            ranges = sorted([int(e[0]), int(e[1]), len(e) - 2] for e in raw)
            return {"ranges": len(ranges),
                    "covered": sum(b - a + 1 for a, b, _ in ranges),
                    "nodes_per_range": sorted({n for _, _, n in ranges})}

        def nodes_lines():
            raw = on_node("CLUSTER", "NODES")
            text = raw if isinstance(raw, str) else "\n".join(
                f"{k} {v}" for k, v in raw.items()) if isinstance(raw, dict) else str(raw)
            lines = [line.split() for line in text.strip().splitlines() if line.strip()]
            return {"lines": len(lines),
                    "min_fields": min((len(x) for x in lines), default=0),
                    "myself": sum("myself" in x[2] for x in lines if len(x) > 2)}

        self.record("cluster.info", info)
        self.record("cluster.shards", shards)
        self.record("cluster.slots", slots)
        self.record("cluster.nodes", nodes_lines)
        self.record("cluster.keyslot", lambda: [
            on_node("CLUSTER", "KEYSLOT", k) for k in ("a", "foo", TAG + "x", "{user1000}.following",
                                           "{}", "{}x", "a{b}c")])
        self.record("cluster.myid_length", lambda: len(str(on_node("CLUSTER", "MYID"))))
        self.record("cluster.countkeysinslot", lambda: on_node(
            "CLUSTER", "COUNTKEYSINSLOT", "0") >= 0)
        self.record("readonly", lambda: on_node("READONLY"))
        self.record("readwrite", lambda: on_node("READWRITE"))
        if self.args.cluster:
            # A key on another shard answers -MOVED when asked directly.
            def moved():
                owner = r.get_node_from_key("foo")
                others = [n for n in r.get_primaries() if n.name != owner.name]
                if not others:
                    return "one shard"
                direct = self.connect(node=others[0])
                try:
                    return direct.get("foo")
                finally:
                    direct.close()

            self.record("cluster.moved", moved)

    def run(self):
        r = self.connect()
        # A rerun starts from the same state: every key here is in slot TAG.
        r.delete(*[TAG + k for k in ("wt", "wt2", "a", "b", "nw", "ro", "fn", "n", "h",
                                     "notify", "other")], "ro:" + TAG + "x")
        try:
            r.function_delete("kythira_interop")
        except redis.exceptions.ResponseError:
            pass
        for step in (self.scripts, self.functions, self.pubsub, self.notifications,
                     self.acl, self.topology):
            try:
                step(r)
            except Exception as exc:
                self.results[f"{step.__name__}.aborted"] = error_code(exc)
        r.close()
        return self.results


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--password-env", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--tls", action="store_true")
    ap.add_argument("--cluster", action="store_true")
    ap.add_argument("--reader-user")
    args = ap.parse_args()
    results = Checker(args, os.environ[args.password_env]).run()
    pathlib.Path(args.out).write_text(json.dumps(results, indent=1, sort_keys=True) + "\n")
    print(f"{len(results)} checks, "
          f"{sum(1 for v in results.values() if str(v).startswith('error:'))} errors")
    return 0


if __name__ == "__main__":
    sys.exit(main())

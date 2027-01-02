#!/usr/bin/env python3
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Record the JSON commands' answers from a reference Redis 8 server.

Writes services/redis/tests/golden/redis/json_vectors.txt, which
redis_json_unit_test replays through Kythira's JSON commands
(.kiro/specs/redis-general-data-types/ task 49): seeded streams of
JSON.SET, JSON.GET, JSON.DEL, JSON.FORGET, JSON.TYPE, JSON.MGET and
JSON.MSET calls over three keys (with SET and DEL of a string key among
them, for the wrong-type answers), random documents and random JSONPath
and legacy paths, each with the server's reply. Every write is followed by
a JSON.GET of each key, so the documents are compared too.

Lines: `V <2|3>` starts a stream on an empty server in that protocol;
`C <hex word>...` is a call (`-` for an empty word); `R <hex reply>` its
reply; `U` before a `C` marks a JSON.GET of several paths, whose object's
members Redis orders by hash (Kythira keeps the argument order), so the
test compares them as a map.

With --ops it records json_ops_vectors.txt instead: the other commands
(NUMINCRBY, NUMMULTBY, STRAPPEND, STRLEN, ARRAPPEND, ARRINDEX, ARRINSERT,
ARRLEN, ARRPOP, ARRTRIM, OBJKEYS, OBJLEN, CLEAR, TOGGLE, MERGE, RESP and
JSON.GET's FORMAT EXPAND / EXPAND1 in RESP3), each write followed by a
JSON.GET of each key. `U` also marks FORMAT EXPAND, whose RESP3 maps Redis
orders by hash.

Usage:
    generate_json_vectors.py HOST PORT OUT [--seed N] [--count N] [--ops]

Run it against a fresh Redis 8.0 (`docker run --rm -p 6391:6379
redis:8.0.6`), whose RedisJSON is the reference. The server's keys are
flushed first. RedisJSON 2.8 aborts on a few filter paths (a panic in
ivalue_manager.rs); a stream stops at such a call, which is left out, and
the script waits for the server to come back.
"""

import argparse
import json
import random
import socket
import time

KEYS = ["j1", "j2", "j3", "s1"]
MEMBER_NAMES = ["a", "b", "c", "x", "y", "a-b", "1", "zz"]


def encode(args):
    out = b"*%d\r\n" % len(args)
    for a in args:
        out += b"$%d\r\n%s\r\n" % (len(a), a)
    return out


class Conn:
    def __init__(self, host, port):
        self.sock = socket.create_connection((host, port))
        self.buf = b""

    def _line(self):
        while b"\r\n" not in self.buf:
            data = self.sock.recv(65536)
            if not data:
                raise ConnectionError("server closed the connection")
            self.buf += data
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line + b"\r\n"

    def _exact(self, n):
        while len(self.buf) < n:
            data = self.sock.recv(65536)
            if not data:
                raise ConnectionError("server closed the connection")
            self.buf += data
        data, self.buf = self.buf[:n], self.buf[n:]
        return data

    def reply(self):
        line = self._line()
        kind = line[:1]
        if kind in b"$=!" and line[1:2] != b"-":
            return line + self._exact(int(line[1:-2]) + 2)
        if kind in b"*~>" and line[1:2] != b"-":
            return line + b"".join(self.reply() for _ in range(int(line[1:-2])))
        if kind == b"%":
            return line + b"".join(self.reply() for _ in range(2 * int(line[1:-2])))
        return line

    def call(self, args):
        self.sock.sendall(encode(args))
        return self.reply()


class Gen:
    """Random documents, paths and calls (one seeded generator)."""

    def __init__(self, seed):
        self.r = random.Random(seed)

    def doc(self, d=0):
        r = self.r
        c = r.random()
        if d > 3 or c < 0.35:
            return r.choice([r.randint(-3, 5), r.choice([0.5, 1.0, 2.5, -1.5]),
                             r.choice(["a", "b", "s", "ab", ""]), True, False, None])
        if c < 0.65:
            return [self.doc(d + 1) for _ in range(r.randint(0, 5))]
        return {r.choice(MEMBER_NAMES[:7]): self.doc(d + 1) for _ in range(r.randint(0, 4))}

    def lit(self):
        r = self.r
        return r.choice([str(r.randint(-3, 5)), r.choice(["0.5", "1.0", "2.5", "-1.5"]),
                         '"a"', "'b'", '"s"', "true", "false", "null"])

    def rel(self):
        return "@" + "".join(self.elem(True) for _ in range(self.r.randint(0, 2)))

    def term(self):
        c = self.r.random()
        if c < 0.25:
            return self.lit()
        if c < 0.75:
            return self.rel()
        return "$" + self.elem(True)

    def single(self):
        r = self.r
        if r.random() < 0.2:
            return self.term()
        op = r.choice(["==", "!=", "<", "<=", ">", ">=", "=~"])
        return self.term() + r.choice(["", " "]) + op + r.choice(["", " "]) + self.term()

    def filt(self, d=0):
        r = self.r
        if d > 1 or r.random() < 0.6:
            return self.single()
        if r.random() < 0.4:
            return self.filt(d + 1) + r.choice([" && ", " || ", "&&", "||"]) + self.filt(d + 1)
        return "(" + self.filt(d + 1) + ")"

    def idx(self):
        return str(self.r.randint(-6, 6))

    def bracket(self, inside_filter):
        r = self.r
        c = r.random()
        if c < 0.15:
            return "[*]"
        if c < 0.35:
            return "[" + self.idx() + "]"
        if c < 0.45:
            return "[" + ",".join(self.idx() for _ in range(r.randint(1, 3))) + "]"
        if c < 0.6:
            s = r.choice(["", self.idx()]) + ":" + r.choice(["", self.idx()])
            if r.random() < 0.4:
                s += ":" + r.choice(["", "1", "2", "3"])
            return "[" + s + "]"
        if c < 0.75:
            names = []
            for _ in range(r.randint(1, 2)):
                q = r.choice(["'", '"'])
                names.append(q + r.choice(MEMBER_NAMES) + q)
            return "[" + ",".join(names) + "]"
        if inside_filter:
            return "[" + self.idx() + "]"
        return "[?(" + self.filt() + ")]"

    def elem(self, inside_filter=False):
        r = self.r
        c = r.random()
        if c < 0.35:
            return "." + r.choice(MEMBER_NAMES)
        if c < 0.45:
            return ".*"
        if c < 0.6 and not inside_filter:
            return ".." + r.choice(MEMBER_NAMES + ["*"])
        if c < 0.65 and not inside_filter:
            return ".." + self.bracket(inside_filter)
        return self.bracket(inside_filter)

    def path(self):
        r = self.r
        if r.random() < 0.1:
            return r.choice(["$", ".", "$.a", ".a", "a", "b[0]", ".x.y"])
        p = "$" + "".join(self.elem() for _ in range(r.randint(0, 3)))
        if r.random() < 0.2:
            q = p[1:]
            p = q if q.startswith(".") or q.startswith("[") else "."
        return p

    def value(self):
        return json.dumps(self.doc(), separators=(",", ":"))

    def bad_value(self):
        v = self.value()
        i = self.r.randrange(len(v) + 1)
        return v[:i] + self.r.choice(list('{}[],:"x-e.0 ')) + v[i + 1:]

    def call(self):
        r = self.r
        c = r.random()
        k = r.choice(KEYS)
        if c < 0.03:
            return ["SET", "s1", "str"]
        if c < 0.05:
            return ["DEL", k]
        if c < 0.3:
            p = r.choice(["$", "."]) if r.random() < 0.3 else self.path()
            a = ["JSON.SET", k, p, self.value() if r.random() < 0.9 else self.bad_value()]
            f = r.random()
            if f < 0.15:
                a.append("NX")
            elif f < 0.3:
                a.append("XX")
            elif f < 0.32:
                a += r.choice([["nx"], ["FOO"], ["XX", "NX"]])
            return a
        if c < 0.45:
            a = [r.choice(["JSON.DEL", "JSON.FORGET"]), k]
            if r.random() < 0.9:
                a.append(self.path())
            return a
        if c < 0.65:
            a = ["JSON.GET", k]
            for _ in range(r.choice([0, 1, 1, 1, 2, 3])):
                o = r.random()
                if o < 0.08:
                    a += [r.choice(["INDENT", "indent"]), r.choice(["  ", "\t", "x"])]
                elif o < 0.13:
                    a += ["NEWLINE", r.choice(["\n", "nl"])]
                elif o < 0.18:
                    a += ["SPACE", r.choice([" ", "_"])]
                elif o < 0.2:
                    a += ["NOESCAPE"]
                else:
                    a.append(self.path())
            return a
        if c < 0.75:
            a = ["JSON.TYPE", k]
            if r.random() < 0.85:
                a.append(self.path())
            return a
        if c < 0.87:
            return ["JSON.MGET"] + [r.choice(KEYS) for _ in range(r.randint(1, 3))] + [self.path()]
        a = ["JSON.MSET"]
        for _ in range(r.randint(1, 3)):
            a += [r.choice(KEYS), r.choice(["$", "$", self.path()]),
                  self.value() if r.random() < 0.95 else self.bad_value()]
        return a


class OpsGen(Gen):
    """The part 2 commands (task 49): every JSON command but DEBUG MEMORY,
    whose byte counts are the module's own, and JSON.MSET."""

    def __init__(self, seed, version):
        super().__init__(seed)
        self.version = version

    def number(self):
        return self.r.choice([str(self.r.randint(-3, 5)), "0.5", "-1.5", "1e308", "2", "x",
                              '"s"', "1.0", "-0", "9223372036854775807",
                              "18446744073709551615", "1e", "[1]"])

    def integer(self):
        r = self.r
        return r.choice([str(r.randint(-6, 6)), str(r.randint(-6, 6)), "x", "+1", "-0", "1.5",
                         "99", "-99", ""])

    def some_value(self):
        return self.value() if self.r.random() < 0.95 else self.bad_value()

    def call(self):
        r = self.r
        c = r.random()
        k = r.choice(KEYS)
        if c < 0.02:
            return ["SET", "s1", "str"]
        if c < 0.03:
            return ["DEL", k]
        if c < 0.12:
            p = r.choice(["$", "."]) if r.random() < 0.3 else self.path()
            return ["JSON.SET", k, p, self.some_value()]
        p = self.path() if r.random() < 0.9 else r.choice(["$", "."])
        op = r.choice(["NUMINCRBY", "NUMMULTBY", "STRAPPEND", "STRLEN", "ARRAPPEND", "ARRINDEX",
                       "ARRINSERT", "ARRLEN", "ARRPOP", "ARRTRIM", "OBJKEYS", "OBJLEN", "CLEAR",
                       "TOGGLE", "MERGE", "RESP", "GET"])
        if op in ("NUMINCRBY", "NUMMULTBY"):
            a = [p, self.number()]
        elif op == "STRAPPEND":
            value = r.choice(['"y"', '"ab"', '""', "1", '"', '{"a":1}'])
            a = [p, value] if r.random() < 0.8 else [value]
        elif op == "ARRAPPEND":
            a = [p] + [self.some_value() for _ in range(r.randint(1, 3))]
        elif op == "ARRINSERT":
            a = [p, self.integer()] + [self.some_value() for _ in range(r.randint(1, 2))]
        elif op == "ARRINDEX":
            a = [p, self.some_value()] + [self.integer() for _ in range(r.choice([0, 0, 1, 2]))]
        elif op == "ARRTRIM":
            a = [p, self.integer(), self.integer()]
        elif op == "ARRPOP":
            a = r.choice([[], [p], [p, self.integer()]])
        elif op == "MERGE":
            a = [p, self.some_value()]
        elif op == "TOGGLE":
            a = [p]
        elif op == "GET":
            if self.version != 3:
                return ["JSON.GET", k, p]
            return (["JSON.GET", k, "FORMAT", r.choice(["EXPAND", "EXPAND1", "STRING"])] +
                    [self.path() for _ in range(r.choice([0, 1, 1, 2]))])
        else:
            a = [p] if r.random() < 0.8 else []
        if r.random() < 0.03:
            a = a[:max(0, len(a) - 1)]
        return ["JSON." + op, k] + a


READS = ("JSON.GET", "JSON.STRLEN", "JSON.ARRLEN", "JSON.OBJKEYS", "JSON.OBJLEN", "JSON.RESP",
         "JSON.ARRINDEX", "JSON.TYPE", "JSON.MGET")


def unordered(a):
    """Whether Redis answers `a` with object members in hash order: a
    JSON.GET of several paths, or one with FORMAT EXPAND (RESP3 maps)."""
    return several_paths(a) or (a[0] == "JSON.GET" and "EXPAND" in a)


def several_paths(a):
    """Whether a JSON.GET names more than one path (options skipped)."""
    if a[0] != "JSON.GET":
        return False
    paths = 0
    i = 2
    while i < len(a):
        w = a[i].upper()
        if w in ("INDENT", "NEWLINE", "SPACE", "FORMAT"):
            i += 2
            continue
        if w != "NOESCAPE":
            paths += 1
        i += 1
    return paths > 1


def connect(host, port):
    for _ in range(60):
        try:
            c = Conn(host, port)
            c.call([b"PING"])
            return c
        except OSError:
            time.sleep(1)
    raise SystemExit("the server did not come back")


def hexw(w):
    return w.hex() if w else "-"


def stream(host, port, version, seed, count, out, ops=False):
    conn = connect(host, port)
    if version == 3:
        conn.call([b"HELLO", b"3"])
    conn.call([b"FLUSHALL"])
    gen = OpsGen(seed, version) if ops else Gen(seed)
    out.write("V %d\n" % version)
    calls = 0
    for _ in range(count):
        a = gen.call()
        batch = [a]
        if a[0] not in READS:
            batch += [["JSON.GET", k] for k in KEYS[:3]]
        for call in batch:
            words = [w.encode() for w in call]
            try:
                reply = conn.call(words)
            except ConnectionError:
                # The module aborted the server: stop this stream.
                return calls
            if unordered(call):
                out.write("U\n")
            out.write("C " + " ".join(hexw(w) for w in words) + "\n")
            out.write("R " + reply.hex() + "\n")
            calls += 1
    return calls


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("host")
    ap.add_argument("port", type=int)
    ap.add_argument("out")
    ap.add_argument("--seed", type=int, default=49)
    ap.add_argument("--count", type=int, default=1500)
    ap.add_argument("--ops", action="store_true",
                    help="the part 2 commands (json_ops_vectors.txt) instead")
    args = ap.parse_args()
    with open(args.out, "w") as out:
        out.write("# JSON command answers of Redis 8 (tools/generate_json_vectors.py%s)\n"
                  % (" --ops" if args.ops else ""))
        total = 0
        for i, version in enumerate([2, 3, 2, 3]):
            total += stream(args.host, args.port, version, args.seed + i, args.count, out,
                            args.ops)
    print("recorded %d calls" % total)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Record the cuckoo filter commands' answers from a reference Redis 8 server.

Writes services/redis/tests/golden/redis/cuckoo_vectors.txt, which
redis_cuckoo_unit_test replays through Kythira's CF.* commands
(.kiro/specs/redis-general-data-types/ task 50): seeded streams of
CF.RESERVE, CF.ADD, CF.ADDNX, CF.INSERT, CF.INSERTNX, CF.EXISTS,
CF.MEXISTS, CF.COUNT, CF.DEL, CF.COMPACT, CF.INFO, CF.DEBUG, CF.SCANDUMP
and CF.LOADCHUNK calls over three keys (with SET and DEL of a string key
among them, for the wrong-type answers), good and bad options, each with
the server's reply. Filters are kept small, so items are kicked between
buckets, filters are added and compacted away, and now and then one is
filled to the module's 32 filters. Every write is followed by CF.DEBUG
and every filter's slots (CF.SCANDUMP from cursor 1 to the end) of the
key it names (of a default-sized filter, one time in four); now and then a filter is copied to another key through
SCANDUMP and LOADCHUNK, as a client restoring one would.

Lines: `V <2|3>` starts a stream on an empty server in that protocol;
`C <hex word>...` is a call (`-` for an empty word); `R <hex reply>` its
reply.

Usage:
    generate_cuckoo_vectors.py HOST PORT OUT [--seed N] [--count N]

Run it against a fresh Redis 8.0 (`docker run --rm -p 6391:6379
redis:8.0.6`), whose RedisBloom is the reference. The server's keys are
flushed first.
"""

import argparse
import random
import socket
import time

KEYS = ["c1", "c2", "c3", "s1"]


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
    """Random calls (one seeded generator)."""

    def __init__(self, seed):
        self.r = random.Random(seed)

    def item(self):
        r = self.r
        if r.random() < 0.3:
            return r.choice(["a", "b", "c", "foo", "bar", "", "x" * 40, "1", "-1", "\x00",
                             "ITEMS"])
        return "i%d" % r.randint(0, 300)

    def number(self, good, bad):
        r = self.r
        if r.random() < 0.8:
            return r.choice(good)
        return r.choice(good + bad)

    def capacity(self):
        return self.number(["2", "4", "5", "8", "10", "16", "30", "64"],
                           ["0", "1", "3", "-1", "x", "-0", "+5", "1073741825", "1.5"])

    def reserve(self, k):
        r = self.r
        a = ["CF.RESERVE", k, self.capacity()]
        words = ["BUCKETSIZE", "MAXITERATIONS", "EXPANSION"]
        for _ in range(r.choice([0, 1, 1, 2, 3])):
            w = r.choice(words)
            if w == "BUCKETSIZE":
                v = self.number(["1", "2", "3", "4"], ["0", "255", "256", "-1", "x", "8"])
            elif w == "MAXITERATIONS":
                v = self.number(["1", "2", "5", "20"], ["0", "65535", "65536", "x"])
            else:
                v = self.number(["0", "1", "2", "3", "4"], ["-1", "32768", "32769", "x", "5"])
            a += [r.choice([w, w.lower()]), v]
        extra = r.random()
        if extra < 0.05:
            a += ["junk", "5"]
        elif extra < 0.08:
            a += ["EXPANSION"]
        elif extra < 0.1:
            a += ["BUCKETSIZE", "2", "BUCKETSIZE", "4"]
        return a

    def insert(self, k):
        r = self.r
        a = [r.choice(["CF.INSERT", "CF.INSERTNX"]), k]
        for _ in range(r.choice([0, 0, 1, 1, 2])):
            o = r.random()
            if o < 0.5:
                a += [r.choice(["CAPACITY", "capacity", "C", "CAPX"]), self.capacity()]
            else:
                a += [r.choice(["NOCREATE", "nocreate", "N", "NOX"])]
        c = r.random()
        if c < 0.03:
            a += [r.choice(["JUNK", ""])]
        if c < 0.06:
            return a
        a += [r.choice(["ITEMS", "items", "I", "ITEMSX"])]
        a += [self.item() for _ in range(r.choice([0, 1, 2, 5, 10, 20]))]
        return a

    def call(self):
        r = self.r
        c = r.random()
        k = r.choice(KEYS)
        if c < 0.02:
            return ["SET", "s1", "str"]
        if c < 0.05:
            return ["DEL", k]
        if c < 0.13:
            return self.reserve(k)
        if c < 0.30:
            return [r.choice(["CF.ADD", "CF.ADD", "CF.ADDNX"]), k, self.item()]
        if c < 0.42:
            return self.insert(k)
        if c < 0.52:
            return ["CF.DEL", k, self.item()]
        if c < 0.54:
            return ["CF.COMPACT", k]
        if c < 0.62:
            return ["CF.EXISTS", k, self.item()]
        if c < 0.67:
            return ["CF.MEXISTS", k] + [self.item() for _ in range(r.randint(1, 6))]
        if c < 0.72:
            return ["CF.COUNT", k, self.item()]
        if c < 0.78:
            return ["CF.INFO", k]
        if c < 0.82:
            return ["CF.DEBUG", k]
        if c < 0.90:
            return ["CF.SCANDUMP", k, r.choice(["0", "1", "2", "9", "-1", "x", "100000", "17"])]
        if c < 0.96:
            return ["CF.LOADCHUNK", k, r.choice(["1", "2", "9", "0", "x", "-5", "17"]),
                    r.choice(["", "junk", "\x00" * 20, "\x01" * 38, "abcdefgh"])]
        # A wrong arity.
        return r.choice([["CF.ADD", k], ["CF.EXISTS", k], ["CF.ADD", k, "a", "b"],
                         ["CF.RESERVE", k], ["CF.RESERVE", k, "8", "BUCKETSIZE"], ["CF.INFO"],
                         ["CF.INFO", k, "x"], ["CF.MEXISTS", k], ["CF.INSERT", k],
                         ["CF.INSERT", k, "ITEMS"], ["CF.SCANDUMP", k],
                         ["CF.LOADCHUNK", k, "1"], ["CF.DEBUG", k, "x"], ["CF.COUNT", k],
                         ["CF.DEL", k], ["CF.COMPACT", k, "x"], ["CF.INSERT", k, "CAPACITY"]])


READS = ("CF.EXISTS", "CF.MEXISTS", "CF.COUNT", "CF.INFO", "CF.DEBUG", "CF.SCANDUMP")


def parse(reply):
    """A reply's tree (enough for SCANDUMP's array of [int, bulk])."""
    def one(b, at):
        kind = b[at:at + 1]
        end = b.index(b"\r\n", at)
        line = b[at + 1:end]
        at = end + 2
        if kind in b"$" and line != b"-1":
            n = int(line)
            return b[at:at + n], at + n + 2
        if kind in b"*~" and line != b"-1":
            out = []
            for _ in range(int(line)):
                v, at = one(b, at)
                out.append(v)
            return out, at
        if kind == b":":
            return int(line), at
        return line, at
    return one(reply, 0)[0]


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


def stream(host, port, version, seed, count, out):
    conn = connect(host, port)
    if version == 3:
        conn.call([b"HELLO", b"3"])
    conn.call([b"FLUSHALL"])
    gen = Gen(seed)
    out.write("V %d\n" % version)
    calls = 0

    def record(call):
        nonlocal calls
        words = [w.encode("latin-1") for w in call]
        reply = conn.call(words)
        out.write("C " + " ".join(hexw(w) for w in words) + "\n")
        out.write("R " + reply.hex() + "\n")
        calls += 1
        return reply

    def dump(key, debug):
        # A filter made by default (1024 slots) is dumped now and then
        # only, to keep the file small.
        if b"buckets:512 " in debug and gen.r.random() < 0.75:
            return
        cursor = 1
        for _ in range(40):
            tree = parse(record(["CF.SCANDUMP", key, str(cursor)]))
            if not isinstance(tree, list) or tree[0] == 0:
                return
            cursor = tree[0]

    for _ in range(count):
        r = gen.r.random()
        if r < 0.03:
            # Copy one filter to another key, chunk by chunk.
            src, dst = gen.r.sample(KEYS[:3], 2)
            record(["DEL", dst])
            cursor = 0
            for _ in range(80):
                tree = parse(record(["CF.SCANDUMP", src, str(cursor)]))
                if not isinstance(tree, list) or tree[0] == 0:
                    break
                cursor = tree[0]
                record(["CF.LOADCHUNK", dst, str(cursor), tree[1].decode("latin-1")])
            record(["CF.DEBUG", dst])
            continue
        if r < 0.035:
            # Fill a tiny filter to its last filter, and past it.
            k = gen.r.choice(KEYS[:3])
            record(["DEL", k])
            record(["CF.RESERVE", k, "2", "BUCKETSIZE", "1", "MAXITERATIONS",
                    gen.r.choice(["1", "3"]), "EXPANSION", "1"])
            for n in range(0, 80, 20):
                record(["CF.INSERT", k, "ITEMS"] + ["f%d" % (n + i) for i in range(20)])
            record(["CF.ADDNX", k, "f0"])
            record(["CF.DEL", k, "f1"])
            record(["CF.ADD", k, "f1"])
            record(["CF.DEBUG", k])
            continue
        a = gen.call()
        if a[0] == "CF.RESERVE" and len(a) > 1 and gen.r.random() < 0.6:
            # Mostly on a free key, so the filter is made.
            record(["DEL", a[1]])
        record(a)
        if a[0] not in READS and len(a) > 1:
            dump(a[1], record(["CF.DEBUG", a[1]]))
    return calls


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("host")
    ap.add_argument("port", type=int)
    ap.add_argument("out")
    ap.add_argument("--seed", type=int, default=50)
    ap.add_argument("--count", type=int, default=700)
    args = ap.parse_args()
    with open(args.out, "w") as out:
        out.write("# Cuckoo filter command answers of Redis 8 "
                  "(tools/generate_cuckoo_vectors.py)\n")
        total = 0
        for i, version in enumerate([2, 3, 2, 3]):
            total += stream(args.host, args.port, version, args.seed + i, args.count, out)
    print("recorded %d calls" % total)


if __name__ == "__main__":
    main()

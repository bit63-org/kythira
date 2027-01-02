#!/usr/bin/env python3
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Record the Bloom filter commands' answers from a reference Redis 8 server.

Writes services/redis/tests/golden/redis/bloom_vectors.txt, which
redis_bloom_unit_test replays through Kythira's BF.* commands
(.kiro/specs/redis-general-data-types/ task 50): seeded streams of
BF.RESERVE, BF.ADD, BF.MADD, BF.INSERT, BF.EXISTS, BF.MEXISTS, BF.INFO,
BF.CARD, BF.DEBUG, BF.SCANDUMP and BF.LOADCHUNK calls over three keys
(with SET and DEL of a string key among them, for the wrong-type
answers), good and bad options, each with the server's reply. Every write
is followed by BF.DEBUG and BF.SCANDUMP of the key it names, so the
filters' layouts and bits are compared too; now and then a filter is
copied to another key through SCANDUMP and LOADCHUNK, as a client
restoring one would.

Lines: `V <2|3>` starts a stream on an empty server in that protocol;
`C <hex word>...` is a call (`-` for an empty word); `R <hex reply>` its
reply.

Usage:
    generate_bloom_vectors.py HOST PORT OUT [--seed N] [--count N]

Run it against a fresh Redis 8.0 (`docker run --rm -p 6391:6379
redis:8.0.6`), whose RedisBloom is the reference. The server's keys are
flushed first.
"""

import argparse
import random
import socket
import time

KEYS = ["b1", "b2", "b3", "s1"]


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
        if r.random() < 0.5:
            return r.choice(["a", "b", "c", "foo", "bar", "", "x" * 40, "1", "-1", "\x00"])
        return "i%d" % r.randint(0, 400)

    def error_rate(self):
        r = self.r
        if r.random() < 0.7:
            return r.choice(["0.01", "0.1", "0.5", "0.001", "0.2", "0.05"])
        return r.choice(["0.01", "0.1", "0.5", "0.001", "0.2", "1e-3", "0.9", "0", "1", "-0.1",
                         "x", "", "0.0001", "inf", "nan"])

    def capacity(self):
        r = self.r
        if r.random() < 0.7:
            return r.choice(["1", "2", "3", "5", "10", "20", "50"])
        return r.choice(["1", "2", "3", "5", "10", "20", "100", "0", "-1", "x", "1.5",
                         "1073741825", "7"])

    def expansion(self):
        r = self.r
        if r.random() < 0.7:
            return r.choice(["1", "2", "3", "0"])
        return r.choice(["1", "2", "3", "0", "-1", "x", "32769", "4"])

    def reserve(self, k):
        r = self.r
        a = ["BF.RESERVE", k, self.error_rate(), self.capacity()]
        extra = r.random()
        if extra < 0.3:
            a += ["EXPANSION", self.expansion()]
        elif extra < 0.45:
            a += [r.choice(["NONSCALING", "nonscaling"])]
        elif extra < 0.5:
            a += ["NONSCALING", "EXPANSION", self.expansion()]
        elif extra < 0.55:
            a += ["EXPANSION"]
        elif extra < 0.6:
            a += [r.choice(["junk", "ITEMS", "CAPACITY 5"])]
        elif extra < 0.62:
            a += ["a", "b", "c", "d"]
        return a

    def insert(self, k):
        r = self.r
        a = ["BF.INSERT", k]
        opts = ["CAPACITY", "ERROR", "EXPANSION", "NOCREATE", "NONSCALING"]
        # The module knows an option by a letter or two.
        spellings = {"CAPACITY": ["C", "capx"], "ERROR": ["ER", "eRRx"],
                     "EXPANSION": ["E", "EZ", "ex"], "NOCREATE": ["NOC", "noCx"],
                     "NONSCALING": ["N", "NC", "nox"], "ITEMS": ["I", "itemsx"]}

        def spell(o):
            return r.choice(spellings[o]) if r.random() < 0.2 else o
        for _ in range(r.choice([0, 0, 1, 1, 2, 3])):
            o = r.choice(opts)
            if o == "CAPACITY":
                a += [spell(o), self.capacity()]
            elif o == "ERROR":
                a += [spell(o), self.error_rate()]
            elif o == "EXPANSION":
                a += [spell(o), self.expansion()]
            else:
                a += [spell(o)]
        c = r.random()
        if c < 0.03:
            a += [r.choice(["JUNK", ""])]
        if c < 0.06:
            return a
        a += [spell("ITEMS")] + [self.item() for _ in range(r.choice([0, 1, 2, 5, 10]))]
        return a

    def call(self):
        r = self.r
        c = r.random()
        k = r.choice(KEYS)
        if c < 0.02:
            return ["SET", "s1", "str"]
        if c < 0.05:
            return ["DEL", k]
        if c < 0.14:
            return self.reserve(k)
        if c < 0.34:
            return ["BF.ADD", k, self.item()]
        if c < 0.46:
            return ["BF.MADD", k] + [self.item() for _ in range(r.randint(1, 12))]
        if c < 0.56:
            return self.insert(k)
        if c < 0.66:
            return ["BF.EXISTS", k, self.item()]
        if c < 0.72:
            return ["BF.MEXISTS", k] + [self.item() for _ in range(r.randint(1, 6))]
        if c < 0.80:
            a = ["BF.INFO", k]
            if r.random() < 0.6:
                a.append(r.choice(["CAPACITY", "size", "FILTERS", "ITEMS", "EXPANSION",
                                   "bogus"]))
            return a
        if c < 0.84:
            return ["BF.CARD", k]
        if c < 0.88:
            return ["BF.DEBUG", k]
        if c < 0.94:
            return ["BF.SCANDUMP", k, r.choice(["0", "1", "2", "9", "-1", "x", "100000"])]
        if c < 0.97:
            return ["BF.LOADCHUNK", k, r.choice(["1", "2", "9", "0", "x"]),
                    r.choice(["", "junk", "\x00" * 20])]
        # A wrong arity.
        return r.choice([["BF.ADD", k], ["BF.EXISTS", k], ["BF.ADD", k, "a", "b"],
                         ["BF.RESERVE", k, "0.1"], ["BF.INFO"], ["BF.CARD"], ["BF.MADD", k],
                         ["BF.INSERT", k], ["BF.SCANDUMP", k], ["BF.LOADCHUNK", k, "1"],
                         ["BF.INFO", k, "a", "b"], ["BF.DEBUG", k, "x"]])


READS = ("BF.EXISTS", "BF.MEXISTS", "BF.INFO", "BF.CARD", "BF.DEBUG", "BF.SCANDUMP")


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

    for _ in range(count):
        a = gen.call()
        if gen.r.random() < 0.03:
            # Copy one filter to another key, chunk by chunk.
            src, dst = gen.r.sample(KEYS[:3], 2)
            record(["DEL", dst])
            cursor = 0
            for _ in range(80):
                reply = record(["BF.SCANDUMP", src, str(cursor)])
                tree = parse(reply)
                if not isinstance(tree, list) or tree[0] == 0:
                    break
                cursor = tree[0]
                record_words = ["BF.LOADCHUNK", dst, str(cursor), tree[1].decode("latin-1")]
                record(record_words)
            record(["BF.DEBUG", dst])
            continue
        if a[0] == "BF.RESERVE" and len(a) > 1 and gen.r.random() < 0.6:
            # Mostly on a free key, so the filter is made.
            record(["DEL", a[1]])
        record(a)
        if a[0] not in READS and len(a) > 1:
            record(["BF.DEBUG", a[1]])
            record(["BF.SCANDUMP", a[1], "1"])
    return calls


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("host")
    ap.add_argument("port", type=int)
    ap.add_argument("out")
    ap.add_argument("--seed", type=int, default=50)
    ap.add_argument("--count", type=int, default=1000)
    args = ap.parse_args()
    with open(args.out, "w") as out:
        out.write("# Bloom filter command answers of Redis 8 "
                  "(tools/generate_bloom_vectors.py)\n")
        total = 0
        for i, version in enumerate([2, 3, 2, 3]):
            total += stream(args.host, args.port, version, args.seed + i, args.count, out)
    print("recorded %d calls" % total)


if __name__ == "__main__":
    main()

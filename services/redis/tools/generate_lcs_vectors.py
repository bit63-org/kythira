#!/usr/bin/env python3
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Record LCS's answers from a reference Redis server.

Writes services/redis/tests/golden/redis/lcs_vectors.txt, which
redis_lcs_unit_test replays through Kythira's LCS
(.kiro/specs/redis-general-data-types/ task 42): seeded pairs of values,
each key a string, absent or a hash, with LEN, IDX, MINMATCHLEN and
WITHMATCHLEN in any order and now and then a bad option, each answered
in RESP2 and in RESP3.

Usage:
    generate_lcs_vectors.py HOST PORT OUT [--seed N] [--count N]

Run it against a fresh Redis 7.4 (`docker run --rm -p 6390:6379
redis:7.4`). The server's keys are flushed first.
"""

import argparse
import random
import socket


def encode(args):
    out = b"*%d\r\n" % len(args)
    for a in args:
        out += b"$%d\r\n%s\r\n" % (len(a), a)
    return out


class Conn:
    def __init__(self, host, port, protocol):
        self.sock = socket.create_connection((host, port))
        self.buf = b""
        if protocol == 3:
            self.call([b"HELLO", b"3"])

    def _line(self):
        while b"\r\n" not in self.buf:
            self.buf += self.sock.recv(65536)
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line

    def _exact(self, n):
        while len(self.buf) < n:
            self.buf += self.sock.recv(65536)
        data, self.buf = self.buf[:n], self.buf[n:]
        return data

    def _reply(self):
        line = self._line()
        kind = line[:1]
        if kind in (b"+", b"-", b":", b"_", b"#", b","):
            return line + b"\r\n"
        if kind in (b"$", b"="):
            n = int(line[1:])
            if n < 0:
                return line + b"\r\n"
            return line + b"\r\n" + self._exact(n + 2)
        if kind in (b"*", b"~", b">"):
            out = line + b"\r\n"
            for _ in range(max(int(line[1:]), 0)):
                out += self._reply()
            return out
        if kind == b"%":
            out = line + b"\r\n"
            for _ in range(2 * int(line[1:])):
                out += self._reply()
            return out
        raise ValueError("unexpected reply %r" % line)

    def call(self, args):
        self.sock.sendall(encode(args))
        return self._reply()


def value(r):
    """A string with repeats, so matches are long, broken and ambiguous."""
    alphabet = r.choice([b"ab", b"abc", b"acgt", b"ohmytext", bytes(range(256))])
    n = r.choice([0, 1, 2, 3, 5, 8, 13, 21, 34, 60, 120])
    out = bytes(r.choice(alphabet) for _ in range(n))
    if r.random() < 0.15:
        out = b"ohmytext" if r.random() < 0.5 else b"mynewtext"
    return out


def number(r):
    pick = r.random()
    if pick < 0.1:
        return r.choice([b"x", b"1.5", b"", b"+1", b"01", b"-0",
                         b"9223372036854775807", b"-9223372036854775808",
                         b"9223372036854775808"])
    return str(r.randint(-3, 8)).encode()


def options(r):
    out = []
    for _ in range(r.choice([0, 0, 1, 1, 2, 2, 3, 4])):
        pick = r.random()
        if pick < 0.25:
            out.append(r.choice([b"IDX", b"idx", b"IDX"]))
        elif pick < 0.45:
            out.append(r.choice([b"LEN", b"len"]))
        elif pick < 0.65:
            out.append(r.choice([b"WITHMATCHLEN", b"withmatchlen"]))
        elif pick < 0.95:
            out.append(r.choice([b"MINMATCHLEN", b"minmatchlen"]))
            if r.random() < 0.95:
                out.append(number(r))
        else:
            out.append(r.choice([b"BOGUS", b"IDXX", b""]))
    # IDX most of the time, so the ranges are what gets compared.
    if r.random() < 0.5 and b"LEN" not in [o.upper() for o in out]:
        out.insert(r.randrange(len(out) + 1), b"IDX")
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("host")
    p.add_argument("port", type=int)
    p.add_argument("out")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--count", type=int, default=3000)
    a = p.parse_args()
    r = random.Random(a.seed)
    c2 = Conn(a.host, a.port, 2)
    c3 = Conn(a.host, a.port, 3)
    c2.call([b"FLUSHALL"])
    lines = [
        "# Copyright (c) 2027 Clark Rawlins",
        "# SPDX-License-Identifier: Apache-2.0",
        "",
        "# LCS's answers from Redis %s, recorded by"
        % c2.call([b"INFO", b"server"]).split(b"redis_version:")[1].split(b"\r\n")[0].decode(),
        "# services/redis/tools/generate_lcs_vectors.py --seed %d --count %d." % (a.seed, a.count),
        "# Each case is a line `C` with the first key, the second key and the",
        "# options in hex (a key is `s:<hex>` for a string, `-` for an absent",
        "# key, `h` for a hash), then lines `R2` and `R3` with the server's",
        "# RESP2 and RESP3 replies in hex.",
    ]
    for _ in range(a.count):
        spec = []
        for key in (b"k1", b"k2"):
            c2.call([b"DEL", key])
            pick = r.random()
            if pick < 0.06:
                spec.append("-")
            elif pick < 0.09:
                c2.call([b"HSET", key, b"f", b"v"])
                spec.append("h")
            else:
                v = value(r)
                c2.call([b"SET", key, v])
                spec.append("s:" + v.hex())
        opts = options(r)
        argv = [b"LCS", b"k1", b"k2"] + opts
        lines.append("C " + " ".join(spec + [o.hex() or "." for o in opts]))
        lines.append("R2 " + c2.call(argv).hex())
        lines.append("R3 " + c3.call(argv).hex())
    with open(a.out, "w") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()

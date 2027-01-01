#!/usr/bin/env python3
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Record the bit commands' answers from a reference Redis server.

Writes services/redis/tests/golden/redis/bitmap_vectors.txt, which
redis_bitmap_unit_test replays through Kythira's bit commands
(.kiro/specs/redis-general-data-types/ task 41): a seeded stream of SET,
HSET, DEL, GET, SETBIT, GETBIT, BITCOUNT, BITPOS, BITOP, BITFIELD and
BITFIELD_RO calls over a few
keys and a hash, each with the server's RESP2 reply.

Usage:
    generate_bitmap_vectors.py HOST PORT OUT [--seed N] [--count N]

Run it against a fresh Redis 7.4 (`docker run --rm -p 6390:6379
redis:7.4`). The server's keys are flushed first.
"""

import argparse
import random
import socket

KEYS = ["a", "b", "c"]
HASH_KEY = "h"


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
        if kind in (b"+", b"-", b":"):
            return line + b"\r\n"
        if kind == b"$":
            n = int(line[1:])
            if n < 0:
                return line + b"\r\n"
            return line + b"\r\n" + self._exact(n + 2)
        if kind == b"*":
            n = int(line[1:])
            out = line + b"\r\n"
            for _ in range(max(n, 0)):
                out += self._reply()
            return out
        raise ValueError("unexpected reply %r" % line)

    def call(self, args):
        self.sock.sendall(encode(args))
        return self._reply()


def value(r):
    n = r.choice([0, 1, 2, 3, 5, 8, 16, 33, 40, 70])
    pick = r.random()
    if pick < 0.2:
        return b"\x00" * n
    if pick < 0.4:
        return b"\xff" * n
    if pick < 0.5:
        return str(r.randint(-1000, 100000)).encode()
    return bytes(r.randrange(256) for _ in range(n))


def index(r, span):
    pick = r.random()
    if pick < 0.05:
        return r.choice([b"9223372036854775807", b"-9223372036854775808", b"x", b"1.5",
                         b"", b"+1", b"01"])
    if pick < 0.3:
        return str(-r.randint(0, span + 5)).encode()
    return str(r.randint(0, span + 5)).encode()


def unit(r):
    return r.choice([b"BIT", b"BYTE", b"bit", b"byte", b"BITS"])


def offset(r):
    pick = r.random()
    if pick < 0.05:
        return r.choice([b"-1", b"x", b"4294967296", b"9223372036854775807",
                         b"", b"1e3"])
    return str(r.choice([r.randint(0, 64), r.randint(0, 700)])).encode()


def bitfield_type(r):
    if r.random() < 0.05:
        return r.choice([b"u64", b"I8", b"x8", b"i0", b"i65", b"i", b"u08", b""])
    return r.choice([b"i", b"u"]) + str(r.choice([1, 2, 3, 5, 7, 8, 13, 16, 31, 32, 63, 64])
                                          ).encode() if r.random() < 0.9 else b"u8"


def bitfield_offset(r):
    pick = r.random()
    if pick < 0.04:
        return r.choice([b"-1", b"x", b"#-1", b"#", b"4294967296", b"#4294967296"])
    if pick < 0.3:
        return b"#" + str(r.randint(0, 12)).encode()
    return str(r.randint(0, 200)).encode()


def bitfield_value(r):
    pick = r.random()
    if pick < 0.03:
        return r.choice([b"x", b"1.5", b""])
    if pick < 0.25:
        return r.choice([b"9223372036854775807", b"-9223372036854775808", b"255", b"256",
                         b"-129", b"128", b"127", b"-128", b"65535", b"4294967295"])
    return str(r.randint(-300, 300)).encode()


def bitfield_ops(r, reads=False):
    out = []
    for _ in range(r.choice([0, 1, 1, 2, 2, 3, 4])):
        pick = r.random()
        if pick < 0.1:
            out += [r.choice([b"OVERFLOW", b"overflow"]),
                    r.choice([b"WRAP", b"SAT", b"FAIL", b"sat", b"fail", b"wrap", b"NONE"])]
            continue
        if reads and pick < 0.85 or pick < 0.4:
            out += [r.choice([b"GET", b"get"]), bitfield_type(r), bitfield_offset(r)]
        else:
            out += [r.choice([b"SET", b"INCRBY", b"incrby", b"set"]), bitfield_type(r),
                    bitfield_offset(r), bitfield_value(r)]
        if r.random() < 0.03:
            out.append(r.choice([b"GET", b"BOGUS", b"SET"]))
    return out


def command(r):
    key = r.choice(KEYS + [HASH_KEY, "z"]).encode()
    pick = r.random()
    if pick < 0.10:
        return [b"SET", r.choice(KEYS).encode(), value(r)]
    if pick < 0.12:
        return [b"DEL", r.choice(KEYS).encode()]
    if pick < 0.13:
        return [b"GET", key]
    if pick < 0.30:
        bit = r.choice([b"0", b"1", b"0", b"1", b"2", b"-1", b"x", b"01"])
        return [b"SETBIT", key, offset(r), bit]
    if pick < 0.42:
        return [b"GETBIT", key, offset(r)]
    if pick < 0.58:
        n = r.choice([0, 2, 2, 3, 3, 1, 4])
        args = [b"BITCOUNT", key]
        if n >= 1:
            args.append(index(r, 80))
        if n >= 2:
            args.append(index(r, 80))
        if n >= 3:
            args.append(unit(r))
        if n >= 4:
            args.append(b"BIT")
        return args
    if pick < 0.78:
        bit = r.choice([b"0", b"1", b"0", b"1", b"2", b"x"])
        n = r.choice([0, 1, 2, 3, 3, 4])
        args = [b"BITPOS", key, bit]
        if n >= 1:
            args.append(index(r, 80))
        if n >= 2:
            args.append(index(r, 80))
        if n >= 3:
            args.append(unit(r))
        if n >= 4:
            args.append(b"BIT")
        return args
    if pick < 0.90:
        return [b"BITFIELD", key] + bitfield_ops(r)
    if pick < 0.94:
        return [b"BITFIELD_RO", key] + bitfield_ops(r, reads=True)
    op = r.choice([b"AND", b"OR", b"XOR", b"NOT", b"and", b"Or", b"xor", b"not", b"NAND"])
    n = 1 if op.upper() == b"NOT" and r.random() < 0.8 else r.randint(1, 4)
    dst = r.choice(KEYS + [HASH_KEY, "d"]).encode()
    srcs = [r.choice(KEYS + [HASH_KEY, "z", "d"]).encode() for _ in range(n)]
    return [b"BITOP", op, dst] + srcs


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("host")
    p.add_argument("port", type=int)
    p.add_argument("out")
    p.add_argument("--seed", type=int, default=41)
    p.add_argument("--count", type=int, default=6000)
    a = p.parse_args()
    r = random.Random(a.seed)
    c = Conn(a.host, a.port)
    c.call([b"FLUSHALL"])
    version = c.call([b"INFO", b"server"])
    redis_version = next(
        (l.split(b":", 1)[1].decode() for l in version.split(b"\r\n")
         if l.startswith(b"redis_version:")), "unknown")
    lines = [
        "# Copyright (c) 2027 Clark Rawlins",
        "# SPDX-License-Identifier: Apache-2.0",
        "",
        "# The bit commands' answers from Redis %s, recorded by" % redis_version,
        "# services/redis/tools/generate_bitmap_vectors.py --seed %d --count %d." % (a.seed,
                                                                                   a.count),
        "# Each case is a line `C` with the call's arguments in hex, then a line",
        "# `R` with the server's RESP2 reply in hex. The calls run in order on",
        "# one keyspace.",
    ]
    # The hash comes back every 40 calls, so type errors keep turning up
    # after a BITOP or SET replaced it.
    calls = []
    for i in range(a.count):
        if i % 40 == 0:
            calls += [[b"DEL", HASH_KEY.encode()], [b"HSET", HASH_KEY.encode(), b"f", b"v"]]
        calls.append(command(r))
    for args in calls:
        reply = c.call(args)
        lines.append("C " + " ".join(x.hex() if x else "-" for x in args))
        lines.append("R " + reply.hex())
    with open(a.out, "w", encoding="ascii") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()

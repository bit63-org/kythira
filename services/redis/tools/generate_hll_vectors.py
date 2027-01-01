#!/usr/bin/env python3
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Record the HyperLogLog commands' answers from a reference Redis server.

Writes services/redis/tests/golden/redis/hll_vectors.txt, which
redis_hyperloglog_unit_test replays through Kythira's PFADD, PFCOUNT and
PFMERGE (.kiro/specs/redis-general-data-types/ task 41): a seeded stream
of those calls with SET, HSET, DEL and GET around them, over a few keys, a
plain string and a hash, each with the server's RESP2 reply.

Two calls are this tool's own, done here as GET, a change and SET, and
replayed the same way by the test:

- `KYT.CORRUPT key kind at value` damages a HyperLogLog (`byte` sets the
  byte at `at` past the header, or appends one to a bare header, `enc`
  sets the encoding byte, `trunc` drops the last `at` bytes, `grow`
  appends `at` copies of `value`);
- `KYT.CARD key n` stores `n` as a valid cached cardinality.

Both first mark the cache stale with bytes 8-14 zero, as Kythira, which
never writes the cache back (deviation D14), keeps it, so the two servers
hold the same bytes afterwards. A `GET` of a HyperLogLog is recorded as a
line `G` with the FNV-1a 64 hash of its reply, bytes 8-15 of the value
zeroed, since that cache is where the two may differ.

Usage:
    generate_hll_vectors.py HOST PORT OUT [--seed N] [--count N]

Run it against a fresh Redis 7.4 (`docker run --rm -p 6390:6379
redis:7.4`). The server's keys are flushed first.
"""

import argparse
import random
import socket

KEYS = ["a", "b", "c"]
STRING_KEY = "s"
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
        raise ValueError("unexpected reply %r" % line)

    def call(self, args):
        self.sock.sendall(encode(args))
        return self._reply()


def fnv64(data):
    h = 0xcbf29ce484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001b3) & 0xffffffffffffffff
    return h


def masked(reply):
    """A GET reply with a HyperLogLog's cache bytes zeroed."""
    if not reply.startswith(b"$") or reply.startswith(b"$-1"):
        return reply
    head, rest = reply.split(b"\r\n", 1)
    body = rest[:-2]
    if len(body) >= 16 and body[:4] == b"HYLL":
        body = body[:8] + b"\x00" * 8 + body[16:]
    return head + b"\r\n" + body + b"\r\n"


def element(r):
    pick = r.random()
    if pick < 0.6:
        return str(r.randint(0, 3000)).encode()
    if pick < 0.8:
        return r.choice([b"", b"a", b"b", b"\x00", b"\xff" * 9, b"hello world"])
    return bytes(r.randrange(256) for _ in range(r.randint(0, 20)))


def keys(r, n):
    return [(r.choice(KEYS) if r.random() < 0.85 else r.choice([STRING_KEY, HASH_KEY, "z"])
             ).encode() for _ in range(n)]


def command(r):
    pick = r.random()
    if pick < 0.50:
        n = r.choice([0, 1, 1, 2, 3, 5, 8, 20])
        if r.random() < 0.04:
            n = r.randint(200, 1500)
        return [b"PFADD", keys(r, 1)[0]] + [element(r) for _ in range(n)]
    if pick < 0.74:
        return [b"PFCOUNT"] + keys(r, r.choice([1, 1, 1, 2, 3]))
    if pick < 0.84:
        return [b"PFMERGE"] + keys(r, r.choice([1, 2, 2, 3, 4]))
    if pick < 0.89:
        return [b"GET", keys(r, 1)[0]]
    if pick < 0.93:
        key = r.choice(KEYS).encode()
        kind = r.choice([b"byte", b"byte", b"byte", b"enc", b"trunc", b"grow"])
        at = {b"byte": r.randint(0, 40), b"enc": 0, b"trunc": r.randint(1, 3),
              b"grow": r.randint(1, 3)}[kind]
        value = r.choice([0x00, 0x01, 0x3f, 0x40, 0x7f, 0x80, 0x83, 0xfc, 0xff, 2])
        return [b"KYT.CORRUPT", key, kind, str(at).encode(), str(value).encode()]
    if pick < 0.95:
        return [b"KYT.CARD", r.choice(KEYS).encode(), str(r.randint(0, 100000)).encode()]
    if pick < 0.97:
        return [b"SET", r.choice(KEYS + [STRING_KEY]).encode(),
                r.choice([b"HYLL", b"HYLL\x01\x00\x00\x00", b"plain", b"HYLL" + b"\x00" * 12,
                          b"HYLL\x00" + b"\x00" * 11])]
    return [b"DEL", r.choice(KEYS).encode()]


def tool_call(c, args):
    """KYT.CORRUPT and KYT.CARD, done as GET, a change and SET."""
    key = args[1]
    got = c.call([b"GET", key])
    if not got.startswith(b"$") or got.startswith(b"$-1"):
        return b"+SKIP\r\n"
    body = bytearray(got.split(b"\r\n", 1)[1][:-2])
    if len(body) < 16 or body[:4] != b"HYLL":
        return b"+SKIP\r\n"
    body[8:15] = b"\x00" * 7
    body[15] = 0x80
    if args[0] == b"KYT.CARD":
        n = int(args[2])
        body[8:16] = n.to_bytes(8, "little")
    else:
        kind, at, value = args[2], int(args[3]), int(args[4])
        if kind == b"byte" and len(body) == 16:
            body.append(value)
        elif kind == b"byte":
            body[16 + at % (len(body) - 16)] = value
        elif kind == b"enc":
            body[4] = value
        elif kind == b"trunc":
            del body[max(16, len(body) - at):]
        else:
            body += bytes([value]) * at
    return c.call([b"SET", key, bytes(body)])


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("host")
    p.add_argument("port", type=int)
    p.add_argument("out")
    p.add_argument("--seed", type=int, default=41)
    p.add_argument("--count", type=int, default=3000)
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
        "# The HyperLogLog commands' answers from Redis %s, recorded by" % redis_version,
        "# services/redis/tools/generate_hll_vectors.py --seed %d --count %d." % (a.seed,
                                                                                a.count),
        "# Each case is a line `C` with the call's arguments in hex, then a line",
        "# `R` with the server's RESP2 reply in hex, or for GET a line `G` with",
        "# the hash of the reply, cache bytes zeroed (see the tool). The calls",
        "# run in order on one keyspace.",
    ]
    # The plain string and the hash come back every 50 calls, so type
    # errors keep turning up after a PFMERGE or SET replaced them, and one
    # sketch starts again, so a damaged one does not stay for good.
    calls = []
    for i in range(a.count):
        if i % 50 == 0:
            calls += [[b"SET", STRING_KEY.encode(), b"not a sketch"], [b"DEL", HASH_KEY.encode()],
                      [b"HSET", HASH_KEY.encode(), b"f", b"v"],
                      [b"DEL", KEYS[(i // 50) % len(KEYS)].encode()]]
        calls.append(command(r))
    for args in calls:
        lines.append("C " + " ".join(x.hex() if x else "-" for x in args))
        if args[0].startswith(b"KYT."):
            lines.append("R " + tool_call(c, args).hex())
        elif args[0] == b"GET":
            lines.append("G %016x" % fnv64(masked(c.call(args))))
        else:
            lines.append("R " + c.call(args).hex())
    with open(a.out, "w", encoding="ascii") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()

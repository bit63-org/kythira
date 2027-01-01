#!/usr/bin/env python3
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Record Redis 7.4's hash field expiry answers from a reference server.

Writes services/redis/tests/golden/redis/hash_ttl_vectors.txt, which
redis_hash_ttl_unit_test replays through Kythira's hash state machine
(.kiro/specs/redis-general-data-types/ task 42): seeded runs of HSET,
HEXPIRE, HPEXPIRE, HEXPIREAT, HPEXPIREAT (with NX, XX, GT and LT),
HPERSIST, HINCRBY, HDEL and the reads, now and then malformed, on one
hash, each answered in RESP2 and RESP3.

The answers must not depend on when a command ran, since the replay
runs each case at the one time the case recorded (`TIME` before it):
deadlines are hours ahead or long past, a relative one is 0 or at least
100 seconds ahead, and HTTL and HPTTL only ask of fields with no
deadline, or none at all. Each case starts from an empty server.

Usage:
    generate_hash_ttl_vectors.py HOST PORT OUT [--seed N] [--count N]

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


FIELDS = [b"a", b"b", b"c", b"d", b"e", b"f"]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("host")
    p.add_argument("port", type=int)
    p.add_argument("out")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--count", type=int, default=600)
    a = p.parse_args()
    r = random.Random(a.seed)
    c2 = Conn(a.host, a.port, 2)
    c3 = Conn(a.host, a.port, 3)
    version = c2.call([b"INFO", b"server"]).split(b"redis_version:")[1].split(b"\r\n")[0]
    lines = [
        "# Copyright (c) 2027 Clark Rawlins",
        "# SPDX-License-Identifier: Apache-2.0",
        "",
        "# Hash field expiry answers from Redis %s, recorded by" % version.decode(),
        "# services/redis/tools/generate_hash_ttl_vectors.py --seed %d --count %d."
        % (a.seed, a.count),
        "# Each case is a line `N` with the server's time in ms, then per",
        "# command a line `C` with its arguments in hex and lines `R2` and",
        "# `R3` with the RESP2 and RESP3 replies in hex (each protocol ran",
        "# the case from an empty server). The key is `h`.",
    ]
    for _ in range(a.count):
        c2.call([b"FLUSHALL"])
        sec, usec = c2.call([b"TIME"]).split(b"\r\n")[2::2][:2]
        now = int(sec) * 1000 + int(usec) // 1000
        lines.append("N %d" % now)
        # Fields whose deadline came from a relative time: their TTL
        # reads depend on the ms the server ran them.
        timed = set()
        deadlined = set()

        case = []

        def run(argv):
            case.append(argv)

        def some_fields():
            n = r.choice([1, 1, 2, 3])
            return [r.choice(FIELDS + [b"zz"]) for _ in range(n)]

        def deadline_args(cmd):
            pick = r.random()
            if cmd in (b"HEXPIRE", b"HPEXPIRE"):
                if pick < 0.15:
                    v = 0
                else:
                    v = r.choice([100, 200, 3600, 86400]) * (1000 if cmd == b"HPEXPIRE" else 1)
                    v += r.randint(0, 50)
                return str(v).encode()
            ms = cmd == b"HPEXPIREAT"
            if pick < 0.2:
                at = r.choice([1, 1000, now - 3600 * 1000])
            else:
                at = now + r.choice([3600, 7200, 86400, 90000]) * 1000 + r.randint(0, 5) * 1000
            return str(at if ms else at // 1000).encode()

        for _ in range(r.randint(3, 14)):
            pick = r.random()
            if pick < 0.2:
                pairs = []
                for f in some_fields():
                    pairs += [f, str(r.randint(0, 99)).encode()]
                    timed.discard(f)
                    deadlined.discard(f)
                run([b"HSET", b"h"] + pairs)
            elif pick < 0.55:
                cmd = r.choice([b"HEXPIRE", b"HPEXPIRE", b"HEXPIREAT", b"HPEXPIREAT"])
                argv = [cmd, b"h", deadline_args(cmd)]
                if r.random() < 0.45:
                    argv.append(r.choice([b"NX", b"XX", b"GT", b"LT", b"nx", b"gt"]))
                fs = some_fields()
                argv += [b"FIELDS", str(len(fs)).encode()] + fs
                bad = r.random()
                if bad < 0.04:
                    argv[3 + (len(argv) > 3 and argv[3] not in (b"FIELDS",))] = b"FIELD"
                elif bad < 0.08:
                    argv[-len(fs) - 1] = str(len(fs) + 1).encode()
                elif bad < 0.1:
                    argv[2] = r.choice([b"-1", b"x", b"9223372036854775807", b"281474976710655"])
                run(argv)
                for f in fs:
                    deadlined.add(f)
                    if cmd in (b"HEXPIRE", b"HPEXPIRE"):
                        timed.add(f)
            elif pick < 0.62:
                fs = some_fields()
                run([b"HPERSIST", b"h", b"FIELDS", str(len(fs)).encode()] + fs)
                for f in fs:
                    timed.discard(f)
                    deadlined.discard(f)
            elif pick < 0.66:
                f = r.choice(FIELDS)
                run([b"HINCRBY", b"h", f, b"1"])
            elif pick < 0.7:
                f = r.choice(FIELDS)
                run([b"HDEL", b"h", f])
                timed.discard(f)
                deadlined.discard(f)
            elif pick < 0.8:
                fs = some_fields()
                if any(f in timed for f in fs):
                    continue
                cmd = r.choice([b"HPEXPIRETIME", b"HEXPIRETIME"])
                if not any(f in deadlined for f in fs):
                    cmd = r.choice([cmd, b"HTTL", b"HPTTL"])
                run([cmd, b"h", b"FIELDS", str(len(fs)).encode()] + fs)
            elif pick < 0.97:
                run(r.choice([[b"HGETALL", b"h"], [b"HLEN", b"h"], [b"HKEYS", b"h"],
                              [b"HGET", b"h", r.choice(FIELDS)], [b"EXISTS", b"h"],
                              [b"TYPE", b"h"], [b"HEXISTS", b"h", r.choice(FIELDS)]]))
            else:
                run([b"RPUSH", b"h", b"x"])
        # Both protocols run the whole case on an empty server in turn:
        # sharing one keyspace, the second would see the first's writes.
        r2 = [c2.call(argv).hex() for argv in case]
        c2.call([b"FLUSHALL"])
        r3 = [c3.call(argv).hex() for argv in case]
        for argv, a2, a3 in zip(case, r2, r3):
            lines.append("C " + " ".join(x.hex() or "." for x in argv))
            lines.append("R2 " + a2)
            lines.append("R3 " + a3)
    with open(a.out, "w") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()

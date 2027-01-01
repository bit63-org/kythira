#!/usr/bin/env python3
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Record Redis 8's HGETDEL, HGETEX and HSETEX answers from a server.

Writes services/redis/tests/golden/redis/hash_ex_vectors.txt, which
redis_hash_ttl_unit_test replays through Kythira's hash state machine
(.kiro/specs/redis-general-data-types/ task 42): seeded runs of HSET,
HSETEX (FNX, FXX, EX, PX, EXAT, PXAT, KEEPTTL), HGETEX (EX, PX, EXAT,
PXAT, PERSIST), HGETDEL, HPEXPIRE and the reads, now and then
malformed, on one hash, each answered in RESP2 and RESP3. The file has
the format of hash_ttl_vectors.txt (generate_hash_ttl_vectors.py).

As there, no answer may depend on when a command ran: deadlines are
hours ahead or long past, a relative one is 0 or at least 100 seconds
ahead, and HPEXPIRETIME only asks of fields whose deadline was absolute
or absent. Each case starts from an empty server, and every call has at
least the command's arity (the gateway checks arity before the store).

Usage:
    generate_hash_ex_vectors.py HOST PORT OUT [--seed N] [--count N]

Run it against a fresh Redis 8.0 (`docker run --rm -p 6391:6379
redis:8.0`). The server's keys are flushed first.
"""

import argparse
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from generate_hash_ttl_vectors import Conn  # noqa: E402

FIELDS = [b"a", b"b", b"c", b"d", b"e"]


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
        "# HGETDEL, HGETEX and HSETEX answers from Redis %s, recorded by" % version.decode(),
        "# services/redis/tools/generate_hash_ex_vectors.py --seed %d --count %d."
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
        timed = set()  # fields whose deadline came from a relative time
        case = []

        def some_fields():
            n = r.choice([1, 1, 2, 3])
            return [r.choice(FIELDS + [b"zz"]) for _ in range(n)]

        def time_option():
            """An option word and its value, as `[word, value]`."""
            word = r.choice([b"EX", b"PX", b"EXAT", b"PXAT", b"ex", b"pxat"])
            up = word.upper()
            if up in (b"EX", b"PX"):
                if r.random() < 0.15:
                    v = 0
                else:
                    v = r.choice([100, 200, 3600]) * (1000 if up == b"PX" else 1)
                    v += r.randint(0, 50)
            else:
                if r.random() < 0.2:
                    at = r.choice([1, 1000, now - 3600 * 1000])
                else:
                    at = now + r.choice([3600, 7200, 86400]) * 1000 + r.randint(0, 5) * 1000
                v = at if up == b"PXAT" else at // 1000
            if r.random() < 0.05:
                v = r.choice([-1, "x", 9223372036854775807, 281474976710655])
            return [word, str(v).encode()]

        def relative(opt):
            return opt and opt[0].upper() in (b"EX", b"PX")

        for _ in range(r.randint(3, 14)):
            pick = r.random()
            if pick < 0.12:
                pairs = []
                for f in some_fields():
                    pairs += [f, str(r.randint(0, 99)).encode()]
                    timed.discard(f)
                case.append([b"HSET", b"h"] + pairs)
            elif pick < 0.2:
                fs = some_fields()
                v = str(r.choice([100000, 3600000]) + r.randint(0, 50)).encode()
                case.append([b"HPEXPIRE", b"h", v, b"FIELDS", str(len(fs)).encode()] + fs)
                timed.update(fs)
            elif pick < 0.45:
                # HSETEX [FNX|FXX] [time|KEEPTTL] FIELDS n field value ...
                opts = []
                cond = r.random()
                if cond < 0.3:
                    opts.append(r.choice([b"FNX", b"FXX", b"fnx"]))
                t = r.random()
                opt = None
                if t < 0.5:
                    opt = time_option()
                    opts += opt
                elif t < 0.65:
                    opts.append(r.choice([b"KEEPTTL", b"keepttl"]))
                fs = some_fields()
                pairs = []
                for f in fs:
                    pairs += [f, str(r.randint(0, 99)).encode()]
                argv = [b"HSETEX", b"h"] + opts + [b"FIELDS", str(len(fs)).encode()] + pairs
                bad = r.random()
                if bad < 0.03:
                    argv.insert(2, r.choice([b"NX", b"GT", b"FIELD"]))
                elif bad < 0.06:
                    argv[argv.index(b"FIELDS") + 1] = r.choice(
                        [str(len(fs) + 1).encode(), b"0", b"-1", b"x"])
                elif bad < 0.08:
                    argv.insert(2, b"FNX")
                    argv.insert(2, b"FXX")
                elif bad < 0.1:
                    argv.insert(2, b"KEEPTTL")
                    argv.insert(2, b"PX")
                    argv.insert(3, b"1000")
                elif bad < 0.11:
                    argv.append(b"extra")
                case.append(argv)
                # A malformed call changes nothing, nor does an FNX or FXX
                # that fails, so only a well-formed unconditional one may
                # clear a field's relative deadline.
                for f in fs:
                    if relative(opt) or bad < 0.11 or cond < 0.3:
                        timed.add(f)
                    elif not any(o.upper() == b"KEEPTTL" for o in opts):
                        timed.discard(f)
            elif pick < 0.65:
                # HGETEX [time|PERSIST] FIELDS n field ...
                opt = None
                t = r.random()
                opts = []
                if t < 0.55:
                    opt = time_option()
                    opts = opt
                elif t < 0.75:
                    opts = [r.choice([b"PERSIST", b"persist"])]
                fs = some_fields()
                argv = [b"HGETEX", b"h"] + opts + [b"FIELDS", str(len(fs)).encode()] + fs
                bad = r.random()
                if bad < 0.03:
                    argv[argv.index(b"FIELDS")] = b"FIELD"
                elif bad < 0.06:
                    argv[argv.index(b"FIELDS") + 1] = r.choice(
                        [str(len(fs) + 1).encode(), b"0", b"x"])
                elif bad < 0.08:
                    argv.insert(2, b"KEEPTTL")
                case.append(argv)
                for f in fs:
                    if relative(opt) or bad < 0.08:
                        timed.add(f)
                    elif opts and opts[0].upper() == b"PERSIST":
                        timed.discard(f)
            elif pick < 0.75:
                fs = some_fields()
                argv = [b"HGETDEL", b"h", b"FIELDS", str(len(fs)).encode()] + fs
                bad = r.random()
                if bad < 0.05:
                    argv[2] = b"FIELD"
                elif bad < 0.1:
                    argv[3] = r.choice([str(len(fs) + 1).encode(), b"0", b"x"])
                case.append(argv)
                if bad >= 0.1:
                    for f in fs:
                        timed.discard(f)
            elif pick < 0.85:
                fs = [f for f in some_fields() if f not in timed]
                if fs:
                    case.append([b"HPEXPIRETIME", b"h", b"FIELDS", str(len(fs)).encode()] + fs)
            elif pick < 0.97:
                case.append(r.choice([[b"HGETALL", b"h"], [b"HLEN", b"h"], [b"EXISTS", b"h"],
                                      [b"HGET", b"h", r.choice(FIELDS)], [b"TYPE", b"h"]]))
            else:
                case.append([b"RPUSH", b"h", b"x"])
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

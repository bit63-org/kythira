#!/usr/bin/env python3
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Record SORT's and SORT_RO's answers from a reference Redis server.

Writes services/redis/tests/golden/redis/sort_vectors.txt, which
redis_sort_unit_test replays through Kythira's SORT
(.kiro/specs/redis-general-data-types/ task 42): a seeded source key (a
list, a set, a sorted set, a string or no key), weight strings `w_<e>`
and hashes `h_<e>` for some of its elements, and BY, LIMIT, GET, ASC,
DESC, ALPHA and STORE in any order, now and then malformed. A STORE
case also records the destination's list.

Cases whose order Redis leaves unspecified are not drawn: a set under a
constant BY without STORE comes out in hash-table order, ALPHA with a BY
pattern leaves equal weights in qsort's order, so those weights are
unique and present, and ALPHA without STORE compares C strings, so no
element holds a NUL byte. Nor is a weight or element past a double's
range: Redis 7.4 tests `errno == ERANGE` after strtod without clearing
errno first, so one out-of-range value can fail a later, unrelated SORT
until something else sets errno (redis_sort_unit_test covers the range
check on its own).

Usage:
    generate_sort_vectors.py HOST PORT OUT [--seed N] [--count N]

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


def element(r, numeric):
    if numeric or r.random() < 0.5:
        pick = r.random()
        if pick < 0.5:
            return str(r.randint(-20, 20)).encode()
        if pick < 0.97:
            return ("%g" % r.uniform(-100, 100)).encode()
        return r.choice([b"1e3", b"-0", b"0x10", b" 5", b"3.0", b"inf", b"-inf",
                         b"007", b"nan", b"12abc", b""])
    alphabet = r.choice([b"ab", b"abcxyz", b"AaBb", b"a-b_"])
    return bytes(r.choice(alphabet) for _ in range(r.randint(0, 5)))


def weight(r):
    pick = r.random()
    if pick < 0.7:
        return str(r.randint(-5, 5)).encode()
    if pick < 0.97:
        return ("%g" % r.uniform(-10, 10)).encode()
    return r.choice([b"abc", b"", b"nan", b"2.5x"])


def number(r):
    if r.random() < 0.1:
        return r.choice([b"x", b"1.5", b"", b"9223372036854775808", b"-9223372036854775808"])
    return str(r.randint(-3, 12)).encode()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("host")
    p.add_argument("port", type=int)
    p.add_argument("out")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--count", type=int, default=1500)
    a = p.parse_args()
    r = random.Random(a.seed)
    c2 = Conn(a.host, a.port, 2)
    c3 = Conn(a.host, a.port, 3)
    c2.call([b"FLUSHALL"])
    lines = [
        "# Copyright (c) 2027 Clark Rawlins",
        "# SPDX-License-Identifier: Apache-2.0",
        "",
        "# SORT's answers from Redis %s, recorded by"
        % c2.call([b"INFO", b"server"]).split(b"redis_version:")[1].split(b"\r\n")[0].decode(),
        "# services/redis/tools/generate_sort_vectors.py --seed %d --count %d." % (a.seed, a.count),
        "# Each case is a line `K` with the source key's type (`list`, `set`,",
        "# `zset`, `string` or `none`) and its elements in hex (a sorted set's",
        "# as score:member), lines `W` and `H` with a weight key's element and",
        "# value, or a hash key's element, field and value, in hex, a line `C`",
        "# with the command in hex (the key is `src`), then lines `R2` and `R3`",
        "# with the server's RESP2 and RESP3 replies and, for STORE, `S` with",
        "# `LRANGE dst 0 -1`'s RESP2 reply and `T` with `TYPE dst`'s, in hex.",
    ]
    for _ in range(a.count):
        c2.call([b"FLUSHALL"])
        kind = r.choice(["list"] * 5 + ["set"] * 5 + ["zset"] * 5 + ["string", "none"])
        numeric = r.random() < 0.7
        n = r.choice([0, 1, 2, 3, 5, 8, 13, 30])
        elems = [element(r, numeric) for _ in range(n)]
        spec = ["K", kind]
        if kind == "list":
            if elems:
                c2.call([b"RPUSH", b"src"] + elems)
            spec += [e.hex() or "." for e in elems]
        elif kind == "set":
            if elems:
                c2.call([b"SADD", b"src"] + elems)
            spec += [e.hex() or "." for e in elems]
        elif kind == "zset":
            scores = {}
            for e in elems:
                scores[e] = r.choice([0, 1, 2, r.randint(-5, 5)])
            for e, sc in scores.items():
                c2.call([b"ZADD", b"src", str(sc).encode(), e])
            spec += ["%d:%s" % (sc, e.hex()) for e, sc in scores.items()]
        elif kind == "string":
            c2.call([b"SET", b"src", b"x"])

        readonly = r.random() < 0.2
        desc = alpha = False
        by = None
        opts = []
        if not numeric and r.random() < 0.7:
            opts.append(b"ALPHA")
            alpha = True
        for _ in range(r.choice([0, 1, 1, 2, 2, 3, 4])):
            pick = r.random()
            if pick < 0.15:
                opts.append(r.choice([b"DESC", b"desc"]))
                desc = True
            elif pick < 0.22:
                opts.append(r.choice([b"ASC", b"asc"]))
                desc = False
            elif pick < 0.4:
                opts.append(r.choice([b"ALPHA", b"alpha"]))
                alpha = True
            elif pick < 0.55:
                opts.append(r.choice([b"LIMIT", b"limit"]))
                opts += [number(r), number(r)]
            elif pick < 0.7:
                by = r.choice([b"w_*", b"nosort", b"h_*->f", b"w_*->", b"x*y"])
                opts += [b"BY", by]
            elif pick < 0.88:
                opts += [b"GET", r.choice([b"#", b"w_*", b"h_*->f", b"h_*->g", b"const"])]
            elif pick < 0.97 and not readonly:
                opts += [b"STORE", b"dst"]
            elif r.random() < 0.4:
                opts.append(r.choice([b"BOGUS", b"LIMIT", b"GET", b"BY", b"STORE"]))
        # ALPHA compares weights with no tie-break, so it sorts only by
        # weights every element has (a missing one is a tie with another).
        if alpha and by in (b"x*y", b"w_*->"):
            opts = [b"w_*" if o == by else o for o in opts]
            by = b"w_*"
        storing = b"STORE" in opts and not readonly
        patterned = by is not None and b"*" in by
        # A constant BY stops the sort for good, even if a pattern follows.
        constant = [opts[i + 1] for i in range(len(opts) - 1)
                    if opts[i] == b"BY" and b"*" not in opts[i + 1]]
        if kind == "set" and constant and not storing:
            for c in constant:
                i = opts.index(c)
                del opts[i - 1:i + 1]
        # Weights and hash fields for some elements; unique when ALPHA
        # sorts by them, so the order is Redis's and not qsort's.
        members = [bytes.fromhex(x.split(":")[1]) if ":" in x else bytes.fromhex(x if x != "." else "")
                   for x in spec[2:]]
        unique = alpha and patterned
        used = set()
        for e in dict.fromkeys(members):
            if unique or r.random() < 0.8:
                w = weight(r)
                if unique:
                    w = w + b"%03d" % len(used)
                    used.add(w)
                c2.call([b"SET", b"w_" + e, w])
                spec_w = ["W", e.hex() or ".", w.hex() or "."]
                lines_w = " ".join(spec_w)
                spec.append("|" + lines_w)
            if unique or r.random() < 0.6:
                v = weight(r)
                if unique:
                    v = v + b"%03d" % len(used)
                    used.add(v)
                c2.call([b"HSET", b"h_" + e, b"f", v])
                spec.append("|H %s %s %s" % (e.hex() or ".", b"f".hex(), v.hex() or "."))
        argv = [b"SORT_RO" if readonly else b"SORT", b"src"] + opts
        head = [x for x in spec if not x.startswith("|")]
        lines.append(" ".join(head))
        for x in spec:
            if x.startswith("|"):
                lines.append(x[1:])
        lines.append("C " + " ".join(o.hex() or "." for o in argv))
        lines.append("R2 " + c2.call(argv).hex())
        c2.call([b"DEL", b"dst"])
        lines.append("R3 " + c3.call(argv).hex())
        if storing:
            lines.append("S " + c2.call([b"LRANGE", b"dst", b"0", b"-1"]).hex())
            lines.append("T " + c2.call([b"TYPE", b"dst"]).hex())
    with open(a.out, "w") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()

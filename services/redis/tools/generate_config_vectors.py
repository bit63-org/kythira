#!/usr/bin/env python3
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Record CONFIG SET's answers from a reference Redis server.

Writes services/redis/tests/golden/redis/config_vectors.txt, which
redis_config_unit_test replays through Kythira's value rules
(.kiro/specs/redis-general-data-types/ task 45). For each parameter of
services/redis/tools/redis_config_params.yaml that Redis can change at
run time, it tries a set of values made for its type (good ones, edge
ones and malformed ones), then records either the error Redis answers
or what CONFIG GET prints afterwards, and sets the default back.

Left out are parameters whose setting would cut the recorder off or
whose outcome depends on the host rather than on the value: the
listener (port, bind, tls-*, unixsocket*), passwords and replication
(requirepass, masterauth, masteruser, replicaof), files and
directories Redis opens (dir, logfile, pidfile, dbfilename, appendfilename,
appenddirname), limits checked against the process (maxclients,
oom-score-adj*, io-threads), and activedefrag, which needs Redis's
own jemalloc.

Each line is `name<TAB>value<TAB>answer`, where the answer is `OK
<printed>` or `ERR <text after "- ">`. No value holds a tab.

Usage:
    generate_config_vectors.py HOST PORT YAML OUT

Run it against a fresh Redis 7.4 (`docker run --rm -p 6390:6379
redis:7.4`).
"""

import socket
import sys

SKIP = {
    "port", "bind", "bind-source-addr", "tls-port", "tls-cluster", "tls-replication",
    "tls-auth-clients", "tls-cert-file", "tls-key-file", "tls-key-file-pass",
    "tls-client-cert-file", "tls-client-key-file", "tls-client-key-file-pass",
    "tls-dh-params-file", "tls-ca-cert-file", "tls-ca-cert-dir", "tls-protocols",
    "tls-ciphers", "tls-ciphersuites", "tls-prefer-server-ciphers",
    "tls-session-caching", "tls-session-cache-size", "tls-session-cache-timeout",
    "unixsocket", "unixsocketperm", "requirepass", "masterauth", "masteruser",
    "replicaof", "dir", "logfile", "pidfile", "dbfilename", "appendfilename",
    "appenddirname", "maxclients", "oom-score-adj", "oom-score-adj-values",
    "io-threads", "activedefrag", "appendonly", "syslog-ident", "aclfile",
    "cluster-config-file", "socket-mark-id", "locale-collate", "proc-title-template",
    "set-proc-title",
}


def encode(args):
    out = b"*%d\r\n" % len(args)
    for a in args:
        a = a.encode() if isinstance(a, str) else a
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

    def read(self):
        line = self._line()
        t, rest = line[:1], line[1:]
        if t in (b"+", b"-", b":"):
            return (t.decode(), rest.decode())
        if t == b"$":
            n = int(rest)
            if n < 0:
                return None
            while len(self.buf) < n + 2:
                self.buf += self.sock.recv(65536)
            data, self.buf = self.buf[:n], self.buf[n + 2:]
            return data.decode()
        if t == b"*":
            return [self.read() for _ in range(int(rest))]
        raise RuntimeError(f"unexpected reply {line!r}")

    def call(self, *args):
        self.sock.sendall(encode(args))
        return self.read()


def parse_yaml(path):
    params, cur = [], None
    for raw in open(path, encoding="utf-8"):
        line = raw.rstrip("\n")
        s = line.strip()
        if not s or s.startswith("#") or s == "params:":
            continue
        if s.startswith("- "):
            cur = {}
            params.append(cur)
            s = s[2:]
        key, _, val = s.partition(":")
        val = val.strip()
        if val.startswith('"'):
            val = val[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        elif val.startswith("["):
            val = [v.strip() for v in val[1:-1].split(",") if v.strip()]
        cur[key] = val
    return params


def candidates(p):
    t, name = p["type"], p["name"]
    common = ["", "abc", " 1", "1 "]
    if t == "bool":
        return ["yes", "no", "YES", "No", "maybe", "1", "0"] + common
    if t in ("int", "memory", "percent", "octal"):
        lo, hi = int(p["min"]), int(p["max"])
        vals = ["0", "1", "-1", "5", "05", "+5", "-0", "12345", str(lo), str(hi), str(lo - 1),
                str(hi + 1), "99999999999999999999", "9223372036854775807",
                "-9223372036854775808", "1k", "1kb", "1KB", "2mb", "1g", "3GB", "1.5", "1.5mb",
                "1b", "7m", "17179869184gb", "0x10"] + common
        if t == "percent":
            vals += ["5%", "0%", "100%", "101%", "-5%", "%", "5%%", "1kb%"]
        return vals
    if t == "enum":
        vals = list(p["values"]) + [v.upper() for v in p["values"]] + ["bogus"] + common
        if p.get("multi") == "yes":
            vals += ["nosave now", "now force", "save nosave", "force now", "default now",
                     "now  force", "save", "now now"]
        return vals
    if name == "save":
        return ["", "100 10", "3600 1 300 100", "0 1", "1 -1", "1", "1 2 3", "10 x", " 5 1",
                "+5 1", "5  1", "1 0", "9999999999 99999999999"]
    if name == "client-output-buffer-limit":
        return ["normal 1 2 3", "normal 1mb 2kb 3", "replica 1 2 3", "slave 1 2 3",
                "pubsub 0 0 0", "master 1 2 3", "bogus 1 2 3", "normal 1 2", "normal -1 2 3",
                "normal 1 2 -3", "normal 1 2 x", "NORMAL 5 6 7 pubsub 8 9 10", ""]
    if name == "latency-tracking-info-percentiles":
        return ["50 99 99.9", "", "0", "100", "100.5", "-1", "abc", "1e1", "50  99", "99.90000",
                " 5", "inf", "nan"]
    if name == "notify-keyspace-events":
        return ["", "KEA", "Kx", "AKE", "KEq", "g$lshzxetmdn", "KA", "nE", "AKEm", "E$"]
    return []


def main(argv):
    if len(argv) != 5:
        sys.stderr.write(__doc__)
        return 2
    host, port, yaml_path, out_path = argv[1], int(argv[2]), argv[3], argv[4]
    c = Conn(host, port)
    lines = []
    for p in parse_yaml(yaml_path):
        flags = p.get("flags", [])
        if p["name"] in SKIP or "immutable" in flags or "protected" in flags:
            continue
        start = c.call("CONFIG", "GET", p["name"])
        default = start[1]
        for value in candidates(p):
            r = c.call("CONFIG", "SET", p["name"], value)
            if r[0] == "+":
                got = c.call("CONFIG", "GET", p["name"])[1]
                answer = "OK " + got
            else:
                text = r[1]
                marker = ") - "
                answer = "ERR " + (text.split(marker, 1)[1] if marker in text else text)
            lines.append(f"{p['name']}\t{value}\t{answer}")
            back = c.call("CONFIG", "SET", p["name"], default)
            if back[0] != "+":
                raise RuntimeError(f"could not restore {p['name']}: {back}")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("# Generated by services/redis/tools/generate_config_vectors.py against "
                "redis:7.4.\n")
        f.write("\n".join(lines) + "\n")
    print(f"{len(lines)} cases")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

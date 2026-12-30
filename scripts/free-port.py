#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Print a free loopback TCP port that no earlier call in this run returned.

Shell test scripts used to pick ports with a one-line bind(("127.0.0.1", 0))
and close the socket. Two such picks are unrelated, so the kernel can hand
back the same port twice: the SNS client suite's split layout got 48033 for
both its fe and seg nodes and seg died with "bind() Address already in use"
(job 163603374836, 2026-12-30). A bind(0) port is also an ephemeral port,
which an outgoing connection from an earlier node can take before the node
meant to listen on it starts.

So, as tests/test_ports.hpp and services/s3/tests/s3_gateway_node_test.py
do, this picks at random BELOW the kernel's ephemeral range, and skips:

  - every port already written to RECORD, the per-run file the calling
    script passes (each call appends its pick there, under an flock, so
    picks from parallel subshells stay distinct too);
  - a port a C++ or Python test process holds a claim on right now (the
    one-byte fcntl lock at offset `port` in $KYTHIRA_TEST_PORT_LOCK_FILE or
    $TMPDIR/kythira-test-ports.lock); the claim cannot be held past this
    process's exit, so it is only checked, never kept;
  - a port something is bound to now.

Usage: free-port.py RECORD [COUNT]   prints COUNT (default 1) ports, one a line.
"""

import fcntl
import os
import random
import socket
import sys


def ephemeral_floor() -> int:
    try:
        with open("/proc/sys/net/ipv4/ip_local_port_range") as f:
            low = int(f.read().split()[0])
            if 1024 < low <= 65535:
                return low
    except (OSError, ValueError, IndexError):
        pass
    return 32768


def open_claims() -> int:
    path = os.environ.get("KYTHIRA_TEST_PORT_LOCK_FILE") or os.path.join(
        os.environ.get("TMPDIR") or "/tmp", "kythira-test-ports.lock")
    try:
        return os.open(path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o666)
    except OSError:
        return -1


def claimed_elsewhere(fd: int, port: int) -> bool:
    if fd < 0:
        return False
    try:
        fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, port, os.SEEK_SET)
    except OSError:
        return True
    fcntl.lockf(fd, fcntl.LOCK_UN, 1, port, os.SEEK_SET)
    return False


def bindable(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    count = int(sys.argv[2]) if len(sys.argv) == 3 else 1
    ceiling = ephemeral_floor()
    floor = 10000 if ceiling > 12000 else 1025
    claims = open_claims()
    with open(sys.argv[1], "a+") as record:
        fcntl.flock(record, fcntl.LOCK_EX)
        record.seek(0)
        taken = {int(line) for line in record.read().split()}
        picked = []
        for _ in range(500 * count):
            if len(picked) == count:
                break
            port = random.randint(floor, ceiling - 1)
            if port in taken or claimed_elsewhere(claims, port) or not bindable(port):
                continue
            taken.add(port)
            picked.append(port)
        if len(picked) < count:
            print(f"free-port.py: no {count} free loopback ports below {ceiling}",
                  file=sys.stderr)
            return 1
        record.write("".join(f"{p}\n" for p in picked))
    print("\n".join(str(p) for p in picked))
    return 0


if __name__ == "__main__":
    sys.exit(main())

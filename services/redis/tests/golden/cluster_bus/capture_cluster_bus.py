#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Capture cluster bus traffic from each pinned Redis and Valkey version.

.kiro/specs/redis-migration-tooling/ task 12. The codec's golden test reads
what this writes, so the decoder is checked against bytes the real servers
sent, not against the encoder's own idea of the format.

For each pinned server this starts one container holding a six-node
cluster (three primaries, one replica each) on 127.0.0.1, every node
announcing a bus port where bus_proxy.py, a sidecar in the same network
namespace, records each frame on its way through. It then drives the
traffic the codec has to read:

- cluster creation (MEET, PING, PONG with gossip and the hostname, human
  nodename and shard id extensions; nodes announce `node-<n>` and
  `human-<n>`);
- PUBLISH and SPUBLISH (PUBLISH, PUBLISHSHARD);
- a manual failover on a replica (MFSTART, FAILOVER_AUTH_REQUEST,
  FAILOVER_AUTH_ACK, UPDATE);
- a primary shut down (PFAIL gossip, FAIL, a failover election);
- CLUSTER FORGET of the dead node on one survivor (the forgotten node
  extension);
- the old primary restarted with its stale configuration (UPDATE).

From everything recorded it keeps up to two frames of each message type
per sender role and extension set, and writes into <name>/:

- frames.bin: the kept frames back to back (each carries its length);
- nodes.txt: `<node id> <client port> <role>` for every node, read from
  CLUSTER NODES after creation (each frame's sender is one of them);
- version.txt: the server's `INFO server` version fields.

MODULE messages need a module and are not captured.

Only the container runtime is needed: $KYTHIRA_CONTAINER_RUNTIME (default
docker; rootless podman works: the sidecar shares the server container's
network namespace, nothing uses host networking or fixed addresses).
$KYTHIRA_RDB_IMAGE_PREFIX replaces "docker.io/" in the image names (for
example "mirror.gcr.io/").

    capture_cluster_bus.py [--only NAME ...]
"""

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent

SERVERS = [
    ("redis-7.2", "docker.io/library/redis:7.2"),
    ("redis-7.4", "docker.io/library/redis:7.4"),
    ("redis-8.0", "docker.io/library/redis:8.0"),
    ("redis-8.2", "docker.io/library/redis:8.2"),
    ("redis-8.4", "docker.io/library/redis:8.4"),
    ("valkey-7.2", "docker.io/valkey/valkey:7.2"),
    ("valkey-8.0", "docker.io/valkey/valkey:8.0"),
    ("valkey-8.1", "docker.io/valkey/valkey:8.1"),
    ("valkey-9.0", "docker.io/valkey/valkey:9.0"),
]
# Extra node options per server: Valkey 9.0's client address extensions
# (ids 4-7) are only sent when configured.
EXTRA = {
    "valkey-9.0": "--cluster-announce-client-ipv4 127.0.0.1 "
                  "--cluster-announce-client-ipv6 ::1 "
                  "--cluster-announce-client-port {port} "
                  "--cluster-announce-client-tls-port {tls}",
}
PYTHON_IMAGE = "docker.io/library/python:3.12-slim"

NODES = 6
PORT = 7000          # client ports 7000-7005
BUS = 17000          # real bus ports
ANNOUNCED_BUS = 27000  # where the proxy listens
HEADER = 2256
GOSSIP = 104
TYPES = ["ping", "pong", "meet", "fail", "publish", "failover_auth_request",
         "failover_auth_ack", "update", "mfstart", "module", "publishshard"]


def runtime():
    return os.environ.get("KYTHIRA_CONTAINER_RUNTIME", "docker")


def image_name(image):
    prefix = os.environ.get("KYTHIRA_RDB_IMAGE_PREFIX")
    if prefix and image.startswith("docker.io/"):
        return prefix + image[len("docker.io/"):]
    return image


def run(*args, check=True):
    return subprocess.run([runtime(), *args], check=check, capture_output=True, text=True)


def cli(server, port, *args, check=True):
    r = run("exec", server, "sh", "-c",
            '"$(command -v valkey-cli || command -v redis-cli)" "$@"', "cli",
            "-p", str(port), *args, check=False)
    if check and r.returncode != 0:
        raise RuntimeError("cli %s: %s" % (" ".join(args), r.stderr or r.stdout))
    return r.stdout


def wait_for(what, pred, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if pred():
                return
        except RuntimeError:
            pass
        time.sleep(0.5)
    raise RuntimeError("timed out waiting for " + what)


def node_command(i, extra=""):
    return ('"$(command -v valkey-server || command -v redis-server)" --port %d --cluster-enabled yes --cluster-port %d '
            "--cluster-config-file nodes-%d.conf --cluster-node-timeout 2000 "
            "--cluster-announce-ip 127.0.0.1 --cluster-announce-bus-port %d "
            "--cluster-announce-hostname node-%d "
            "--cluster-announce-human-nodename human-%d "
            "--protected-mode no --save '' --appendonly no --dir /tmp "
            % (PORT + i, BUS + i, i, ANNOUNCED_BUS + i, i, i)
            + extra.format(port=PORT + i, tls=PORT + 100 + i))


def server_script(extra):
    return " ".join(node_command(i, extra) + " &" for i in range(NODES)) + " wait"


def frame_key(frame):
    """(type, role bit, extension types) of a full-header frame, or None."""
    if len(frame) < 16 or frame[:4] != b"RCmb":
        return None
    kind = struct.unpack(">H", frame[12:14])[0]
    if kind & 0x8000:
        return ("light", kind & 0x7FFF)
    if len(frame) < HEADER:
        return None
    flags = struct.unpack(">H", frame[2250:2252])[0]
    exts = ()
    if kind in (0, 1, 2):
        count = struct.unpack(">H", frame[14:16])[0]
        n = struct.unpack(">H", frame[2214:2216])[0]
        at = HEADER + count * GOSSIP
        types = []
        for _ in range(n):
            if at + 8 > len(frame):
                break
            length, t, _unused = struct.unpack(">IHH", frame[at:at + 8])
            types.append(t)
            at += max(length, 8)
        exts = tuple(types)
    return (kind, flags & 3, exts)


def capture(name, image, out_dir):
    tag = "kyt-bus-%d" % os.getpid()
    server, proxy = tag + "-s", tag + "-p"
    work = Path(tempfile.mkdtemp(prefix="kyt-bus-"))
    os.chmod(work, 0o777)
    try:
        run("run", "-d", "--name", server, "--entrypoint", "sh", image_name(image),
            "-c", server_script(EXTRA.get(name, "")))
        pairs = ["%d:%d" % (ANNOUNCED_BUS + i, BUS + i) for i in range(NODES)]
        run("run", "-d", "--name", proxy, "--network", "container:" + server,
            "-v", "%s:/out:Z" % work, "-v", "%s:/bus_proxy.py:ro,Z" % (HERE / "bus_proxy.py"),
            image_name(PYTHON_IMAGE), "python3", "/bus_proxy.py", "/out", *pairs)
        for i in range(NODES):
            wait_for("node %d" % i, lambda i=i: "PONG" in cli(server, PORT + i, "ping"))
        cli(server, PORT, "--cluster", "create",
            *["127.0.0.1:%d" % (PORT + i) for i in range(NODES)],
            "--cluster-replicas", "1", "--cluster-yes")
        for i in range(NODES):
            wait_for("cluster ok on %d" % i,
                     lambda i=i: "cluster_state:ok" in cli(server, PORT + i, "cluster", "info"))
        time.sleep(3)
        nodes = []
        for line in cli(server, PORT, "cluster", "nodes").splitlines():
            f = line.split()
            port = int(f[1].split("@")[0].split(":")[1])
            nodes.append((f[0], port, "replica" if "slave" in f[2] else "primary"))
        cli(server, PORT, "publish", "kyt-channel", "hello")
        cli(server, PORT, "-c", "spublish", "kyt-shard-channel", "hello")
        replica = next(n for n in nodes if n[2] == "replica")
        cli(server, replica[1], "cluster", "failover")
        time.sleep(5)
        # Shut down a primary that still has a replica.
        roles = {}
        for line in cli(server, PORT, "cluster", "nodes").splitlines():
            f = line.split()
            roles[f[0]] = (f[2], f[3], int(f[1].split("@")[0].split(":")[1]))
        primaries = [i for i, r in roles.items() if "master" in r[0]
                     and any(o[1] == i for o in roles.values())]
        victim = primaries[0]
        cli(server, roles[victim][2], "shutdown", "nosave", check=False)
        time.sleep(10)
        survivor = next(r[2] for i, r in roles.items() if i != victim)
        cli(server, survivor, "cluster", "forget", victim, check=False)
        time.sleep(4)
        # Bring the old primary back with its stale view: the others tell it
        # who owns its slots now.
        run("exec", "-d", server, "sh", "-c", node_command(roles[victim][2] - PORT, EXTRA.get(name, "")))
        time.sleep(6)
        info = cli(server, survivor, "info", "server")
    finally:
        run("rm", "-f", server, proxy, check=False)
    kept = []
    seen = {}
    for f in sorted(work.glob("frames-*.bin")):
        data = f.read_bytes()
        at = 0
        while at + 9 <= len(data):
            total = struct.unpack(">I", data[at + 5:at + 9])[0]
            frame = data[at + 1:at + 1 + total]
            at += 1 + total
            key = frame_key(frame)
            if key is None:
                continue
            if seen.get(key, 0) < 2:
                seen[key] = seen.get(key, 0) + 1
                kept.append(frame)
    shutil.rmtree(work, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "frames.bin").write_bytes(b"".join(kept))
    (out_dir / "nodes.txt").write_text(
        "".join("%s %d %s\n" % n for n in sorted(nodes)))
    version = [l.strip() for l in info.splitlines()
               if l.startswith(("redis_version:", "valkey_version:", "server_name:"))]
    (out_dir / "version.txt").write_text("\n".join(version) + "\n")
    summary = {}
    for k in seen:
        kind = k[1] if k[0] == "light" else k[0]
        label = TYPES[kind] if kind < len(TYPES) else str(kind)
        if k[0] == "light":
            label = "light " + label
        summary[label] = summary.get(label, 0) + seen[k]
    print("%s: %d frames %s" % (name, len(kept), sorted(summary.items())))


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--only", nargs="*", default=None)
    a = p.parse_args()
    for name, image in SERVERS:
        if a.only and name not in a.only:
            continue
        capture(name, image, HERE / name)
    return 0


if __name__ == "__main__":
    sys.exit(main())

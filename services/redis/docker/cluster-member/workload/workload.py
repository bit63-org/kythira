#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""redis-py RedisCluster writer for the cluster member scenario.

INCRs 1000 counters spread over every slot, round robin, until /tmp/stop
exists, keeping per counter how many INCRs were acknowledged and how many
were sent. Then it reads every counter back and prints one RESULT line:
a counter below its acknowledged count lost a write; one above its sent
count was written by someone else. Errors are counted apart while
/tmp/fault exists (the test kills a gateway inside that window) and
outside it, where none is allowed.

Everything it prints also goes to /tmp/py.log, which the test reads with
`exec cat`: under rootless Podman the container log goes through
journald, whose rate limit drops lines when the Kythira nodes log fast,
and lost the first-error lines (and could lose the RESULT line).
"""

import os
import sys
import time

import redis.connection
from redis.backoff import ExponentialBackoff
from redis.cluster import ClusterNode, RedisCluster
from redis.retry import Retry

COUNTERS = 1000

# Every INCR a connection sends, retries included: RedisCluster resends a
# command whose connection broke, and the first copy may have been
# applied, so a counter can rightly reach the number of sends but not more.
SENT = {}
_send_command = redis.connection.AbstractConnection.send_command


def _counting_send_command(self, *args, **kwargs):
    # incr() is sent as INCRBY key 1.
    if len(args) >= 2 and str(args[0]).upper() in ("INCR", "INCRBY"):
        SENT[args[1]] = SENT.get(args[1], 0) + 1
    return _send_command(self, *args, **kwargs)


redis.connection.AbstractConnection.send_command = _counting_send_command


def say(line):
    """Prints `line` and appends it to /tmp/py.log (see the docstring)."""
    print(line, flush=True)
    with open("/tmp/py.log", "a", encoding="utf-8") as f:
        f.write(line + "\n")


def phase():
    """The scenario step the test is in (it writes /tmp/phase), for errors."""
    try:
        with open("/tmp/phase", encoding="utf-8") as f:
            return f.read().strip() or "-"
    except OSError:
        return "-"


def main():
    seeds = [s.rsplit(":", 1) for s in os.environ["KYTHIRA_CM_SEEDS"].split(",")]
    nodes = [ClusterNode(h, int(p)) for h, p in seeds]
    rc = None
    while rc is None:
        try:
            rc = RedisCluster(
                startup_nodes=nodes,
                decode_responses=True,
                username=os.environ.get("KYTHIRA_CM_USER"),
                password=os.environ.get("KYTHIRA_CM_PASSWORD"),
                retry=Retry(ExponentialBackoff(cap=1.0, base=0.05), 20),
                # Keep refreshing the topology through the seed names.
                # By default redis-py swaps its startup nodes for the IPs
                # of the nodes CLUSTER SLOTS listed at the last refresh;
                # while the member owns every slot that is the member's
                # gateway alone. Rootless Podman gives a killed and
                # restarted container a new IP, so once that gateway dies
                # no startup node is reachable again and every later
                # command and the read-back fail with "Redis Cluster
                # cannot be connected" (Docker keeps the IP, which hid it).
                dynamic_startup_nodes=False,
                socket_timeout=5,
                socket_connect_timeout=5,
            )
        except Exception as e:  # noqa: BLE001 - the cluster may not be up yet
            say(f"py: waiting for the cluster: {e}")
            time.sleep(1)
    acked = [0] * COUNTERS
    steady = {}
    faulted = {}
    client_bug = {}
    ops = 0
    i = 0
    say("py: writing")
    while not os.path.exists("/tmp/stop"):
        key = f"py:{i}"
        try:
            rc.incr(key)
            acked[i] += 1
            ops += 1
        except Exception as e:  # noqa: BLE001 - every error is counted
            name = type(e).__name__
            bucket = faulted if os.path.exists("/tmp/fault") else steady
            if isinstance(e, AttributeError) and "redis_connection" in str(e):
                # redis-py follows -ASK only to a node its slot cache
                # knows, and CLUSTER SLOTS leaves out a primary owning no
                # slots: the EXPORT targets here, emptied by the import.
                # Resharding into an empty Redis primary trips the same.
                bucket = client_bug
            if name not in bucket:
                say(f"py: {time.strftime('%H:%M:%S')} [{phase()}] {name}: {e}")
            bucket[name] = bucket.get(name, 0) + 1
            time.sleep(0.05)
        i = (i + 1) % COUNTERS
    lost = over = 0
    for n in range(COUNTERS):
        for attempt in range(20):
            try:
                v = int(rc.get(f"py:{n}") or 0)
                break
            except Exception as e:  # noqa: BLE001
                if attempt == 19:
                    say(f"py: read-back failed: {e}")
                    return 1
                time.sleep(0.5)
        if v < acked[n]:
            lost += 1
            say(f"py: py:{n} = {v} < {acked[n]} acknowledged")
        elif v > SENT.get(f"py:{n}", 0):
            over += 1
            say(f"py: py:{n} = {v} > {SENT.get(f'py:{n}', 0)} sent")
    say(
        f"RESULT py ops={ops} lost={lost} over={over} "
        f"steady_errors={sum(steady.values())} fault_errors={sum(faulted.values())} "
        f"steady={steady} fault={faulted} client_bug={client_bug}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

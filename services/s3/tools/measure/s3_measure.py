#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""PUT and GET throughput and latency by object size against one S3
endpoint (.kiro/specs/s3-compatible-storage/ task 23, Requirement 17.6).

usage: s3_measure.py --endpoint URL [--ca FILE] [--sizes 4K,64K,1M,8M,64M]
                     [--clients 8] [--seconds 20] [--label NAME] [--json OUT]

For each size: `--clients` threads, each with its own boto3 client, PUT
objects of that size under their own keys for `--seconds`, then GET the
objects they wrote, round robin, for as long. Every request is timed from
the call to the last byte of the answer (a GET reads its whole body). The
result per size and operation: requests per second, MiB per second, and
the 50th, 90th and 99th percentile latency in milliseconds; errors are
counted, never retried (the clients have retries off), so a number never
hides a failure.

Credentials come from the environment (AWS_ACCESS_KEY_ID and
AWS_SECRET_ACCESS_KEY). PUTs are single requests sent as boto3 sends
them (aws-chunked with a CRC32 trailer by default), never multipart, so
the largest size measures one request; the clients are threads of one
Python process, so at small sizes the client's CPU is part of what is
measured. measure_layouts.sh
runs it against layout.py's co-located and split layouts on one host.
"""

import argparse
import json
import os
import sys
import threading
import time

UNITS = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30}


def parse_size(text):
    text = text.strip().upper().rstrip("IB").rstrip("B")
    if text and text[-1] in UNITS:
        return int(float(text[:-1]) * UNITS[text[-1]])
    return int(text)


def size_label(n):
    for unit in ("G", "M", "K"):
        if n >= UNITS[unit] and n % UNITS[unit] == 0:
            return f"{n // UNITS[unit]} {unit}iB"
    return f"{n} B"


def percentile(sorted_values, p):
    """Nearest-rank percentile of an ascending list (None when empty)."""
    if not sorted_values:
        return None
    rank = max(1, -(-len(sorted_values) * p // 100))
    return sorted_values[int(rank) - 1]


def summarise(latencies, errors, size, seconds):
    lat = sorted(latencies)
    n = len(lat)
    ms = [None if v is None else round(v * 1000, 1)
          for v in (percentile(lat, 50), percentile(lat, 90), percentile(lat, 99))]
    return {"requests": n, "errors": errors, "per_second": round(n / seconds, 1),
            "mib_per_second": round(n * size / seconds / (1 << 20), 1),
            "p50_ms": ms[0], "p90_ms": ms[1], "p99_ms": ms[2]}


def make_client(endpoint, ca):
    import boto3
    from botocore.config import Config

    return boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1", verify=ca,
                        config=Config(retries={"max_attempts": 1}, connect_timeout=10,
                                      read_timeout=300, max_pool_connections=2,
                                      s3={"addressing_style": "path"}))


def phase(clients, seconds, work):
    """Runs work(client index, client, deadline) on every client in parallel;
    returns (latencies, errors, elapsed)."""
    lat, errors, lock = [], [0], threading.Lock()

    def run(i, c):
        mine, bad = work(i, c, time.monotonic() + seconds)
        with lock:
            lat.extend(mine)
            errors[0] += bad

    start = time.monotonic()
    threads = [threading.Thread(target=run, args=(i, c)) for i, c in enumerate(clients)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return lat, errors[0], time.monotonic() - start


def measure_size(clients, bucket, size, seconds):
    body = os.urandom(size)
    written = [[] for _ in clients]

    def put(i, c, deadline):
        mine, bad, n = [], 0, 0
        while time.monotonic() < deadline:
            key = f"s{size}/c{i}/{n}"
            t = time.monotonic()
            try:
                c.put_object(Bucket=bucket, Key=key, Body=body)
                mine.append(time.monotonic() - t)
                written[i].append(key)
            except Exception:  # noqa: BLE001 - counted, never retried
                bad += 1
            n += 1
        return mine, bad

    def get(i, c, deadline):
        mine, bad, n = [], 0, 0
        keys = written[i]
        while keys and time.monotonic() < deadline:
            t = time.monotonic()
            try:
                data = c.get_object(Bucket=bucket, Key=keys[n % len(keys)])["Body"].read()
                if len(data) != size:
                    raise ValueError("short read")
                mine.append(time.monotonic() - t)
            except Exception:  # noqa: BLE001
                bad += 1
            n += 1
        return mine, bad

    lat, bad, took = phase(clients, seconds, put)
    puts = summarise(lat, bad, size, took)
    lat, bad, took = phase(clients, seconds, get)
    gets = summarise(lat, bad, size, took)
    # Delete what this size wrote so the next size starts from the same disk.
    for i, c in enumerate(clients):
        for start in range(0, len(written[i]), 1000):
            batch = written[i][start:start + 1000]
            try:
                c.delete_objects(Bucket=bucket, Delete={
                    "Objects": [{"Key": k} for k in batch], "Quiet": True})
            except Exception:  # noqa: BLE001 - the sweep collects them later
                pass
    return {"size": size, "put": puts, "get": gets}


def markdown(label, results):
    lines = [f"| {label} | {size_label(r['size'])} | "
             f"{r['put']['per_second']} / {r['put']['mib_per_second']} | "
             f"{r['put']['p50_ms']} / {r['put']['p90_ms']} / {r['put']['p99_ms']} | "
             f"{r['get']['per_second']} / {r['get']['mib_per_second']} | "
             f"{r['get']['p50_ms']} / {r['get']['p90_ms']} / {r['get']['p99_ms']} | "
             f"{r['put']['errors'] + r['get']['errors']} |" for r in results]
    return "\n".join(lines)


HEADER = ("| Layout | Size | PUT req/s / MiB/s | PUT p50 / p90 / p99 ms | "
          "GET req/s / MiB/s | GET p50 / p90 / p99 ms | Errors |\n"
          "|---|---|---|---|---|---|---|")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--endpoint", required=True)
    p.add_argument("--ca")
    p.add_argument("--sizes", default="4K,64K,1M,8M,64M")
    p.add_argument("--clients", type=int, default=8)
    p.add_argument("--seconds", type=float, default=20)
    p.add_argument("--label", default="endpoint")
    p.add_argument("--bucket", default="kythira-measure")
    p.add_argument("--json")
    p.add_argument("--header", action="store_true", help="print the table header first")
    a = p.parse_args(argv)
    sizes = [parse_size(s) for s in a.sizes.split(",") if s]
    clients = [make_client(a.endpoint, a.ca) for _ in range(a.clients)]
    try:
        clients[0].create_bucket(Bucket=a.bucket)
    except clients[0].exceptions.BucketAlreadyOwnedByYou:
        pass
    results = []
    for size in sizes:
        print(f"{a.label}: {size_label(size)}", file=sys.stderr, flush=True)
        results.append(measure_size(clients, a.bucket, size, a.seconds))
    if a.json:
        with open(a.json, "w") as f:
            json.dump({"label": a.label, "clients": a.clients, "seconds": a.seconds,
                       "results": results}, f, indent=1)
    if a.header:
        print(HEADER)
    print(markdown(a.label, results))
    return 0 if all(r["put"]["errors"] + r["get"]["errors"] == 0 for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())

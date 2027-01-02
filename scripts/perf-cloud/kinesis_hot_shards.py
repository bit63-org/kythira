#!/usr/bin/env python3
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Hot-shard and latency driver for the Kinesis measurement rows.

services/kinesis/doc/throughput.md's rows ("hot shards in one group" and
"co-located against the four-way split") were taken with this load:

  latency     one client, N rounds of a 1 KiB PutRecord and then a GetRecords
              on its shard, paced at the GetRecords limit (5 a second).
  throughput  one process per shard offering 1.25 MiB/s to its shard: 25
              records of 10 KiB every 200 ms, ExplicitHashKey pinned to the
              shard, each call sent to the next endpoint in turn, SDK retries
              off so a throttled or failed call counts as not accepted.

It prints one JSON object per run on stdout. The Kinesis cloud measurement
workflow (.github/workflows/kinesis-cloud-measure.yml) runs it on the
driver instance; it runs the same way against a local cluster.

Usage:
  kinesis_hot_shards.py --endpoints h:p[,h:p...] --keys FILE latency --rounds 500
  kinesis_hot_shards.py --endpoints h:p[,h:p...] --keys FILE throughput --shards 8 --seconds 60
"""

import argparse
import json
import multiprocessing as mp
import os
import sys
import time

import boto3
import botocore.config


def client(endpoint, keys):
    return boto3.client(
        "kinesis",
        endpoint_url="http://" + endpoint,
        region_name="us-east-1",
        aws_access_key_id=keys[0],
        aws_secret_access_key=keys[1],
        config=botocore.config.Config(
            retries={"max_attempts": 0}, max_pool_connections=4, read_timeout=30
        ),
    )


def pct(values, p):
    """The p-th quantile in milliseconds, nearest rank."""
    if not values:
        return None
    v = sorted(values)
    return round(v[min(len(v) - 1, int(len(v) * p))] * 1000, 1)


def make_stream(c, name, shards):
    try:
        c.create_stream(StreamName=name, ShardCount=shards)
    except c.exceptions.ResourceInUseException:
        pass
    for _ in range(120):
        try:
            s = c.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
            if s["StreamStatus"] == "ACTIVE":
                return
        except Exception:  # noqa: BLE001 - the stream may not be visible yet
            pass
        time.sleep(1)
    raise SystemExit(f"stream {name} never became ACTIVE")


def latency(endpoints, keys, rounds):
    clients = [client(e, keys) for e in endpoints]
    make_stream(clients[0], "lat", 1)
    shard = clients[0].describe_stream(StreamName="lat")["StreamDescription"]["Shards"][0]
    it = clients[0].get_shard_iterator(
        StreamName="lat", ShardId=shard["ShardId"], ShardIteratorType="LATEST"
    )["ShardIterator"]
    put, get, failed = [], [], 0
    for i in range(rounds):
        c = clients[i % len(clients)]
        t0 = time.perf_counter()
        try:
            c.put_record(StreamName="lat", Data=os.urandom(1024), PartitionKey=f"k{i}",
                         ExplicitHashKey="0")
            put.append(time.perf_counter() - t0)
            t = time.perf_counter()
            r = c.get_records(ShardIterator=it, Limit=100)
            get.append(time.perf_counter() - t)
            it = r["NextShardIterator"]
        except Exception:  # noqa: BLE001 - counted, not retried
            failed += 1
        time.sleep(max(0.0, 0.22 - (time.perf_counter() - t0)))
    return {"put_p50_ms": pct(put, 0.5), "put_p99_ms": pct(put, 0.99),
            "get_p50_ms": pct(get, 0.5), "get_p99_ms": pct(get, 0.99),
            "rounds": rounds, "failed": failed}


def shard_worker(endpoints, keys, stream, hash_key, seconds, queue):
    clients = [client(e, keys) for e in endpoints]
    lat, accepted, i = [], 0, 0
    end = time.time() + seconds
    nxt = time.time()
    while time.time() < end:
        recs = [{"Data": os.urandom(10240), "PartitionKey": "p", "ExplicitHashKey": hash_key}
                for _ in range(25)]
        t = time.perf_counter()
        try:
            r = clients[i % len(clients)].put_records(StreamName=stream, Records=recs)
            # Data plus the one-byte partition key, as the write limit counts.
            accepted += sum(10241 for x in r["Records"] if "SequenceNumber" in x)
        except Exception:  # noqa: BLE001 - a failed call accepted nothing
            pass
        lat.append(time.perf_counter() - t)
        i += 1
        nxt += 0.2
        time.sleep(max(0.0, nxt - time.time()))
    queue.put((accepted, lat))


def throughput(endpoints, keys, shards, seconds):
    name = f"tp{shards}"
    c = client(endpoints[0], keys)
    make_stream(c, name, shards)
    time.sleep(2)
    described = c.describe_stream(StreamName=name)["StreamDescription"]["Shards"][:shards]
    q = mp.Queue()
    procs = [mp.Process(target=shard_worker,
                        args=(endpoints, keys, name, s["HashKeyRange"]["StartingHashKey"],
                              seconds, q))
             for s in described]
    for p in procs:
        p.start()
    results = [q.get() for _ in procs]
    for p in procs:
        p.join()
    lat = [x for r in results for x in r[1]]
    per = [r[0] / seconds / 1048576 for r in results]
    return {"shards": shards, "seconds": seconds,
            "per_shard_min_mib_s": round(min(per), 3),
            "per_shard_mean_mib_s": round(sum(per) / len(per), 3),
            "total_mib_s": round(sum(per), 2),
            "put_records_p50_ms": pct(lat, 0.5), "put_records_p99_ms": pct(lat, 0.99)}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--endpoints", required=True, help="host:port[,host:port...]")
    ap.add_argument("--keys", required=True,
                    help="a KINESIS_STATIC_KEYS_FILE; its first key signs every call")
    ap.add_argument("--label", default="", help="copied into the output")
    sub = ap.add_subparsers(dest="mode", required=True)
    lat = sub.add_parser("latency")
    lat.add_argument("--rounds", type=int, default=500)
    tp = sub.add_parser("throughput")
    tp.add_argument("--shards", type=int, required=True)
    tp.add_argument("--seconds", type=int, default=30)
    a = ap.parse_args()
    endpoints = a.endpoints.split(",")
    with open(a.keys, encoding="utf-8") as f:
        # KINESIS_STATIC_KEYS_FILE format: the first key that is not a comment.
        keys = next(line.split() for line in f if line.strip() and not line.startswith("#"))
    if a.mode == "latency":
        out = latency(endpoints, keys, a.rounds)
    else:
        out = throughput(endpoints, keys, a.shards, a.seconds)
    out = {"label": a.label, "mode": a.mode, **out}
    print(json.dumps(out), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

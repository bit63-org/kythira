#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Publish and delivery latency and throughput by fan-out
(.kiro/specs/sns-compatible-notifications/ Requirement 12.5, the
measurement row).

One fresh topic on SNS_ENDPOINT (several, comma-separated, spread the
publishers over the nodes of a cluster), with FANOUT raw SQS
subscriptions to queues on SQS_ENDPOINT and, with --http, one raw HTTP
subscription to an endpoint this tool serves:

  publish   PUBLISHERS threads call Publish (one BODY-byte message each,
            carrying its send time) for SECONDS, as fast as they can or at
            --rate publishes a second between them; reports messages a
            second and per-call latency.
  deliver   one consumer thread per queue loops ReceiveMessage (10 at most,
            1 s wait) and DeleteMessageBatch while the publishers run and
            until every message has come to every subscription (or
            --drain seconds pass). Delivery latency is a message's arrival
            at the consumer less its send time, so it includes the
            consumer's receive; throughput is deliveries a second over the
            whole run.

With --fifo the topic and queues are FIFO, one message group per
publisher, a unique deduplication id per message. The tool fails if any
subscription misses a message.

Credentials come from the usual AWS environment; the region defaults to
us-east-1. Prints one JSON object, and with --markdown a table row for
doc/measurements.md.
"""

import argparse
import http.server
import json
import os
import sys
import threading
import time
import uuid

import boto3
from botocore.config import Config


def client(service, endpoint):
    return boto3.client(
        service, endpoint_url=endpoint,
        region_name=os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1",
        config=Config(retries={"max_attempts": 10, "mode": "standard"}, max_pool_connections=64))


def pct(values, p):
    if not values:
        return 0.0
    values = sorted(values)
    return values[min(len(values) - 1, int(len(values) * p / 100))] * 1000.0


class Arrivals:
    """Per subscription: message id -> first arrival latency."""

    def __init__(self, names):
        self.lock = threading.Lock()
        self.seen = {n: {} for n in names}
        self.duplicates = 0

    def note(self, sub, body, now):
        try:
            doc = json.loads(body)
        except ValueError:
            return
        with self.lock:
            if doc["id"] in self.seen[sub]:
                self.duplicates += 1
            else:
                self.seen[sub][doc["id"]] = now - doc["t"]

    def complete(self, ids):
        with self.lock:
            return all(len(s) >= ids for s in self.seen.values())


def serve_http(arrivals, host):
    class Hook(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
            kind = self.headers.get("x-amz-sns-message-type")
            if kind == "SubscriptionConfirmation":
                Hook.confirm = json.loads(body)
            else:
                arrivals.note("http", body, time.time())
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    Hook.confirm = None
    server = http.server.ThreadingHTTPServer(("0.0.0.0", 0), Hook)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, Hook, "http://%s:%d/" % (host, server.server_address[1])


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("sns_endpoint")
    ap.add_argument("sqs_endpoint")
    ap.add_argument("--fanout", type=int, default=1, help="SQS subscriptions")
    ap.add_argument("--http", action="store_true", help="add one HTTP subscription")
    ap.add_argument("--http-host", default="127.0.0.1",
                    help="the address sns_node reaches this tool's HTTP endpoint at")
    ap.add_argument("--fifo", action="store_true")
    ap.add_argument("--publishers", type=int, default=8)
    ap.add_argument("--seconds", type=float, default=10)
    ap.add_argument("--body", type=int, default=256)
    ap.add_argument("--rate", type=float, default=0,
                    help="publishes a second over all publishers (0: as fast as they go)")
    ap.add_argument("--drain", type=float, default=120)
    ap.add_argument("--label", default="")
    ap.add_argument("--markdown", action="store_true")
    args = ap.parse_args()

    endpoints = args.sns_endpoint.split(",")
    sns = client("sns", endpoints[0])
    sqs = client("sqs", args.sqs_endpoint)
    tag = "load-" + uuid.uuid4().hex[:8]
    suffix = ".fifo" if args.fifo else ""
    topic = sns.create_topic(Name=tag + suffix,
                             Attributes={"FifoTopic": "true"} if args.fifo else {})["TopicArn"]
    queues = []
    for i in range(args.fanout):
        url = sqs.create_queue(QueueName="%s-%d%s" % (tag, i, suffix),
                               Attributes={"FifoQueue": "true"} if args.fifo else {})["QueueUrl"]
        arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=arn,
                      Attributes={"RawMessageDelivery": "true"})
        queues.append(url)
    names = ["q%d" % i for i in range(args.fanout)] + (["http"] if args.http else [])
    arrivals = Arrivals(names)
    server = None
    if args.http:
        server, hook, url = serve_http(arrivals, args.http_host)
        sns.subscribe(TopicArn=topic, Protocol="http", Endpoint=url,
                      Attributes={"RawMessageDelivery": "true"})
        end = time.time() + 60
        while hook.confirm is None and time.time() < end:
            time.sleep(0.1)
        if hook.confirm is None:
            sys.exit("the HTTP subscription was never confirmed")
        sns.confirm_subscription(TopicArn=topic, Token=hook.confirm["Token"])

    stop_consumers = threading.Event()

    def consume(i, url):
        c = client("sqs", args.sqs_endpoint)
        while not stop_consumers.is_set():
            r = c.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
            msgs = r.get("Messages", [])
            now = time.time()
            for m in msgs:
                arrivals.note("q%d" % i, m["Body"], now)
            if msgs:
                c.delete_message_batch(QueueUrl=url, Entries=[
                    {"Id": str(k), "ReceiptHandle": m["ReceiptHandle"]} for k, m in enumerate(msgs)])

    consumers = [threading.Thread(target=consume, args=(i, u), daemon=True) for i, u in enumerate(queues)]
    for t in consumers:
        t.start()

    latencies, lock, counter = [], threading.Lock(), [0]
    pad = "x" * max(0, args.body - 64)
    start = time.time()
    deadline = start + args.seconds

    def publish(n):
        c = client("sns", endpoints[n % len(endpoints)])
        mine = []
        gap = args.publishers / args.rate if args.rate else 0
        next_at = time.time() + gap * n / max(1, args.publishers)
        while time.time() < deadline:
            if gap:
                wait = next_at - time.time()
                if wait > 0:
                    time.sleep(wait)
                next_at += gap
            with lock:
                counter[0] += 1
                mid = counter[0]
            body = json.dumps({"id": mid, "t": time.time(), "p": pad})
            extra = {"MessageGroupId": "g%d" % n, "MessageDeduplicationId": str(mid)} if args.fifo else {}
            t0 = time.time()
            c.publish(TopicArn=topic, Message=body, **extra)
            mine.append(time.time() - t0)
        with lock:
            latencies.extend(mine)

    publishers = [threading.Thread(target=publish, args=(n,)) for n in range(args.publishers)]
    for t in publishers:
        t.start()
    for t in publishers:
        t.join()
    published_for = time.time() - start
    sent = counter[0]
    end = time.time() + args.drain
    while time.time() < end and not arrivals.complete(sent):
        time.sleep(0.2)
    stop_consumers.set()
    for t in consumers:
        t.join()
    if server:
        server.shutdown()
    elapsed = time.time() - start

    with arrivals.lock:
        delivered = {n: len(s) for n, s in arrivals.seen.items()}
        lat = [v for s in arrivals.seen.values() for v in s.values()]
    for url in queues:
        sqs.delete_queue(QueueUrl=url)
    sns.delete_topic(TopicArn=topic)
    out = {
        "label": args.label, "fifo": args.fifo, "fanout": args.fanout, "http": args.http,
        "publishers": args.publishers, "published": sent,
        "publish_per_s": round(sent / published_for, 1),
        "publish_p50_ms": round(pct(latencies, 50), 1), "publish_p99_ms": round(pct(latencies, 99), 1),
        "deliveries": sum(delivered.values()), "deliveries_per_s": round(sum(delivered.values()) / elapsed, 1),
        "delivery_p50_ms": round(pct(lat, 50), 1), "delivery_p99_ms": round(pct(lat, 99), 1),
        "duplicates": arrivals.duplicates, "missing": {n: sent - d for n, d in delivered.items() if d < sent},
    }
    print(json.dumps(out))
    if args.markdown:
        subs = "%d SQS%s" % (args.fanout, " + HTTP" if args.http else "")
        load = "%d at %g/s" % (args.publishers, args.rate) if args.rate else "%d" % args.publishers
        print("| %s | %s | %s | %s | %.0f | %.1f / %.1f | %.0f | %.1f / %.1f |" % (
            args.label, "FIFO" if args.fifo else "standard", subs, load,
            out["publish_per_s"], out["publish_p50_ms"], out["publish_p99_ms"],
            out["deliveries_per_s"], out["delivery_p50_ms"], out["delivery_p99_ms"]))
    return 1 if out["missing"] else 0


if __name__ == "__main__":
    sys.exit(main())

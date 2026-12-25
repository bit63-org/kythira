#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Load and admin calls for the SNS migration-path scenario.

`.kiro/specs/sns-compatible-notifications/` task 10, Requirement 11.3.
Runs in the scenario's clients image (services/sns/docker/sns_clients/):

  sns_path_load.py wait URL...
      Wait until every SNS listener answers ListTopics.
  sns_path_load.py admin URL PATH [BODY]
      One membership call (`/_kythira/sns/v1/membership/...`), signed with
      $SNS_FORWARD_SECRET over the path and the body as the nodes sign
      theirs. Prints the answer; exits 1 unless it is 2xx.
  sns_path_load.py move VIA FROM TO URL...
      Evacuate data node FROM onto TO through the data node at VIA, then
      wait until the group's leader, among the data nodes at URL..., says
      the move is done (TO votes, FROM holds no seat).
  sns_path_load.py store URL local|volume [SEGMENT_NODE]
      Move the publish log of the data node at URL in place, to its own
      disk or to a volume on a segment node, and wait until it is done.
  sns_path_load.py run
      The load. A standard topic fans out to a Kythira SQS queue and to an
      HTTP endpoint this process serves on :8080 (the compose service
      `load`); a FIFO topic to a FIFO queue. Every message is published
      until some node acknowledges it, over whichever node of
      $SNS_ENDPOINTS answers. On SIGTERM it stops publishing, waits for
      everything acknowledged to arrive, and prints one JSON summary line:
      counts, duplicates (allowed: delivery is at least once) and
      `problems`, which is empty when no acknowledged message went missing
      from any subscriber and every FIFO group arrived in order.
"""

import hashlib
import hmac
import http.server
import json
import os
import signal
import sys
import threading
import time
import urllib.request

import boto3
import botocore.config
import botocore.exceptions

REGION = "us-east-1"
GROUPS = 4
HOOK_PORT = 8080
DRAIN_SECONDS = 120


def log(*parts):
    print(time.strftime("%H:%M:%S"), *parts, flush=True)


def endpoints():
    return [u for u in os.environ.get("SNS_ENDPOINTS", "").split(",") if u]


def client(service, url):
    return boto3.client(
        service,
        region_name=REGION,
        endpoint_url=url,
        config=botocore.config.Config(
            connect_timeout=3,
            read_timeout=10,
            retries={"max_attempts": 1, "mode": "standard"},
        ),
    )


class Rotating:
    """Calls an SNS action on the first node that answers, moving on from
    one that refuses or does not answer, until it succeeds."""

    def __init__(self, urls):
        self._urls = urls
        self._clients = [client("sns", u) for u in urls]
        self._at = 0
        self._lock = threading.Lock()

    def call(self, action, stop=None, **kwargs):
        while True:
            with self._lock:
                c = self._clients[self._at]
                url = self._urls[self._at]
            try:
                r = getattr(c, action)(**kwargs)
                r["_via"] = url
                return r
            except (botocore.exceptions.BotoCoreError, botocore.exceptions.ClientError):
                with self._lock:
                    if self._clients[self._at] is c:
                        self._at = (self._at + 1) % len(self._clients)
                if stop is not None and stop.is_set():
                    return None
                time.sleep(0.2)


# ---- wait / admin -----------------------------------------------------------


def cmd_wait(urls):
    deadline = time.time() + 180
    for u in urls:
        # The subscriber SQS node answers ListQueues; every other URL is SNS.
        sqs = u == os.environ.get("SQS_ENDPOINT")
        c = client("sqs" if sqs else "sns", u)
        while True:
            try:
                if sqs:
                    c.list_queues()
                else:
                    c.list_topics()
                break
            except (botocore.exceptions.BotoCoreError, botocore.exceptions.ClientError) as e:
                if time.time() > deadline:
                    log("not answering:", u, e)
                    return 1
                time.sleep(1)
    return 0


def admin_call(url, path, body="{}"):
    """One signed membership call: (status, parsed body), or (0, None)."""
    secret = os.environ["SNS_FORWARD_SECRET"].encode()
    t = str(int(time.time()))
    mac = hmac.new(secret, (t + "\n" + path + "\n" + body).encode(), hashlib.sha256).hexdigest()
    req = urllib.request.Request(
        url + path,
        data=body.encode(),
        method="POST",
        headers={"Content-Type": "application/json", "x-kythira-forward": t + ":" + mac},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, None
    except (OSError, ValueError):
        return 0, None


def cmd_admin(url, path, body="{}"):
    code, out = admin_call(url, path, body)
    log(code, json.dumps(out))
    return 0 if 200 <= code < 300 else 1


def cmd_move(via, src, dst, urls):
    body = json.dumps({"node": src, "targets": [dst], "replicas": 3})
    deadline = time.time() + 300
    while True:
        code, out = admin_call(via, "/_kythira/sns/v1/membership/evacuate", body)
        if code == 200:
            break
        if time.time() > deadline:
            log("evacuate refused:", code, out)
            return 1
        time.sleep(2)
    while time.time() < deadline:
        for u in urls:
            code, st = admin_call(u, "/_kythira/sns/v1/membership/status")
            if code == 200 and st.get("leader") and st.get("done"):
                if dst in st.get("voters", []) and src not in st.get("voters", []):
                    log("moved", src, "to", dst, json.dumps(st))
                    return 0
        time.sleep(1)
    log("the move of", src, "onto", dst, "did not finish")
    return 1


def cmd_store(url, to, node=None):
    body = {"to": to}
    if node:
        body["segment_node"] = node
    deadline = time.time() + 300
    while True:
        code, out = admin_call(url, "/_kythira/sns/v1/membership/store", json.dumps(body))
        if code == 202:
            break
        if time.time() > deadline:
            log("store move refused:", code, out)
            return 1
        time.sleep(2)
    while time.time() < deadline:
        code, st = admin_call(url, "/_kythira/sns/v1/membership/store-status")
        state = st.get("state") if code == 200 and st else None
        if state == "done":
            log("publish log of", url, "moved to", to, node or "", json.dumps(st))
            return 0
        if state == "refused":
            log("store move refused:", json.dumps(st))
            return 1
        time.sleep(1)
    log("the store move of", url, "did not finish")
    return 1


# ---- run --------------------------------------------------------------------


class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.sent_std = []
        self.acked = {}
        self.sent_fifo = {g: [] for g in range(GROUPS)}
        self.got_sqs = []
        self.got_http = []
        self.got_fifo = {g: [] for g in range(GROUPS)}
        self.confirmed = threading.Event()


STATE = State()


class Hook(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(n) or b"{}")
        self.send_response(200)
        self.end_headers()
        kind = body.get("Type")
        if kind == "SubscriptionConfirmation":
            threading.Thread(target=confirm, args=(body["SubscribeURL"],), daemon=True).start()
        elif kind == "Notification":
            with STATE.lock:
                STATE.got_http.append(body["Message"])


def confirm(url):
    for _ in range(120):
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                if r.status == 200:
                    STATE.confirmed.set()
                    return
        except OSError:
            pass
        time.sleep(1)
    log("could not confirm the HTTP subscription")


def setup(sns, sqs):
    std_q = sqs.create_queue(QueueName="path-std")["QueueUrl"]
    fifo_q = sqs.create_queue(
        QueueName="path-fifo.fifo",
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
    )["QueueUrl"]
    arn = lambda q: sqs.get_queue_attributes(QueueUrl=q, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]
    std_t = sns.call("create_topic", Name="path")["TopicArn"]
    fifo_t = sns.call(
        "create_topic",
        Name="path.fifo",
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "true"},
    )["TopicArn"]
    raw = {"RawMessageDelivery": "true"}
    sns.call("subscribe", TopicArn=std_t, Protocol="sqs", Endpoint=arn(std_q), Attributes=raw)
    sns.call("subscribe", TopicArn=fifo_t, Protocol="sqs", Endpoint=arn(fifo_q), Attributes=raw)
    subscribe_http(sns, std_t)
    return std_q, fifo_q, std_t, fifo_t


def subscribe_http(sns, topic):
    sns.call(
        "subscribe",
        TopicArn=topic,
        Protocol="http",
        Endpoint="http://load:%d/hook" % HOOK_PORT,
    )


def publish_std(sns, topic, stop):
    n = 0
    while not stop.is_set():
        m = "s-%d" % n
        r = sns.call("publish", stop=stop, TopicArn=topic, Message=m)
        if r is None:
            return
        with STATE.lock:
            STATE.sent_std.append(m)
            # Where and when each was acknowledged, for a missing one.
            STATE.acked[m] = "%s %s %s" % (time.strftime("%H:%M:%S"), r["_via"], r.get("MessageId"))
        n += 1
        time.sleep(0.02)


def publish_fifo(sns, topic, stop):
    seq = [0] * GROUPS
    g = 0
    while not stop.is_set():
        m = "f-%d-%d" % (g, seq[g])
        # The same body until acknowledged: content-based deduplication
        # keeps a retried publish that did commit from arriving twice.
        r = sns.call("publish", stop=stop, TopicArn=topic, Message=m, MessageGroupId="g%d" % g)
        if r is None:
            return
        with STATE.lock:
            STATE.sent_fifo[g].append(seq[g])
        seq[g] += 1
        g = (g + 1) % GROUPS
        time.sleep(0.02)


def consume(sqs, queue, fifo, stop):
    while not stop.is_set():
        try:
            r = sqs.receive_message(QueueUrl=queue, MaxNumberOfMessages=10, WaitTimeSeconds=1)
        except (botocore.exceptions.BotoCoreError, botocore.exceptions.ClientError):
            time.sleep(0.5)
            continue
        msgs = r.get("Messages", [])
        with STATE.lock:
            for m in msgs:
                body = m["Body"]
                if fifo:
                    _, g, s = body.split("-")
                    STATE.got_fifo[int(g)].append(int(s))
                else:
                    STATE.got_sqs.append(body)
        if msgs:
            try:
                sqs.delete_message_batch(
                    QueueUrl=queue,
                    Entries=[
                        {"Id": str(i), "ReceiptHandle": m["ReceiptHandle"]}
                        for i, m in enumerate(msgs)
                    ],
                )
            except (botocore.exceptions.BotoCoreError, botocore.exceptions.ClientError):
                pass


def missing():
    with STATE.lock:
        sqs = set(STATE.got_sqs)
        hook = set(STATE.got_http)
        m_sqs = [m for m in STATE.sent_std if m not in sqs]
        m_http = [m for m in STATE.sent_std if m not in hook]
        m_fifo = []
        for g in range(GROUPS):
            have = set(STATE.got_fifo[g])
            m_fifo += ["f-%d-%d" % (g, s) for s in STATE.sent_fifo[g] if s not in have]
    return m_sqs, m_http, m_fifo


def summary(final=False):
    m_sqs, m_http, m_fifo = missing()
    problems = []
    if m_sqs:
        problems.append("standard queue missing %d, first %s" % (len(m_sqs), m_sqs[:5]))
        if final:
            for m in m_sqs[:5]:
                log("missing", m, "acknowledged", STATE.acked.get(m))
    if m_http:
        problems.append("http endpoint missing %d, first %s" % (len(m_http), m_http[:5]))
    if m_fifo:
        problems.append("fifo queue missing %d, first %s" % (len(m_fifo), m_fifo[:5]))
    with STATE.lock:
        for g in range(GROUPS):
            # In order per group: each new sequence number is higher than
            # every one before it, a repeat of the last aside.
            last = -1
            for s in STATE.got_fifo[g]:
                if s < last:
                    problems.append("fifo group %d out of order: %d after %d" % (g, s, last))
                    break
                last = s
        dup = lambda got: len(got) - len(set(got))
        out = {
            "sent_standard": len(STATE.sent_std),
            "sent_fifo": sum(len(v) for v in STATE.sent_fifo.values()),
            "received_sqs": len(STATE.got_sqs),
            "received_http": len(STATE.got_http),
            "received_fifo": sum(len(v) for v in STATE.got_fifo.values()),
            "duplicates_sqs": dup(STATE.got_sqs),
            "duplicates_http": dup(STATE.got_http),
            "duplicates_fifo": sum(dup(v) for v in STATE.got_fifo.values()),
            "problems": problems,
        }
    return out


def cmd_run():
    server = http.server.ThreadingHTTPServer(("0.0.0.0", HOOK_PORT), Hook)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    urls = endpoints()
    sns = Rotating(urls)
    sqs = client("sqs", os.environ["SQS_ENDPOINT"])
    while True:
        try:
            std_q, fifo_q, std_t, fifo_t = setup(sns, sqs)
            break
        except (botocore.exceptions.BotoCoreError, botocore.exceptions.ClientError) as e:
            log("setup:", e)
            time.sleep(1)
    # The confirmation is sent once. A restarted load container can be
    # unreachable by name for a while under rootless Podman (aardvark-dns
    # still answers the old address), so subscribe again, as a real
    # subscriber would, which sends a new confirmation.
    deadline = time.monotonic() + 120
    while not STATE.confirmed.wait(15) and time.monotonic() < deadline:
        log("no confirmation yet; subscribing again")
        try:
            subscribe_http(sns, std_t)
        except (botocore.exceptions.BotoCoreError, botocore.exceptions.ClientError) as e:
            log("subscribe:", e)
    if not STATE.confirmed.is_set():
        log("the HTTP subscription was never confirmed")
        return 1

    stop_pub = threading.Event()
    stop_all = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop_pub.set())
    threads = [
        threading.Thread(target=publish_std, args=(sns, std_t, stop_pub)),
        threading.Thread(target=publish_fifo, args=(sns, fifo_t, stop_pub)),
        threading.Thread(target=consume, args=(sqs, std_q, False, stop_all)),
        threading.Thread(target=consume, args=(sqs, fifo_q, True, stop_all)),
    ]
    for t in threads:
        t.start()
    log("ready")
    last = time.time()
    while not stop_pub.wait(1):
        if time.time() - last >= 10:
            last = time.time()
            s = summary()
            s.pop("problems")
            log("progress", json.dumps(s))
    for t in threads[:2]:
        t.join()
    deadline = time.time() + DRAIN_SECONDS
    while time.time() < deadline and any(missing()):
        time.sleep(1)
    stop_all.set()
    for t in threads[2:]:
        t.join()
    log(json.dumps(summary(final=True)))
    server.shutdown()
    return 0


def main(argv):
    if len(argv) >= 2 and argv[1] == "wait":
        return cmd_wait(argv[2:])
    if len(argv) in (4, 5) and argv[1] == "admin":
        return cmd_admin(*argv[2:])
    if len(argv) >= 6 and argv[1] == "move":
        return cmd_move(argv[2], argv[3], argv[4], argv[5:])
    if len(argv) in (4, 5) and argv[1] == "store":
        return cmd_store(*argv[2:])
    if len(argv) == 2 and argv[1] == "run":
        return cmd_run()
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))

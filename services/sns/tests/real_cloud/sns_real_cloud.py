#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""The SNS real-cloud bundle's checks (run_real_cloud.sh drives them).

.kiro/specs/sns-compatible-notifications/ task 12 (Requirement 12.4):

    sns_real_cloud.py sqs  --kythira URL --region R --out DIR
        A Kythira topic delivers to real Amazon SQS queues: standard and
        FIFO, raw and wrapped. Every message must arrive once, raw bodies
        unchanged with their attributes, wrapped ones as notifications
        whose signature verifies against the node's certificate, FIFO ones
        in order per group.

    sns_real_cloud.py http --kythira URL --region R --out DIR
        A real SNS topic and a Kythira topic deliver the same messages to
        one HTTPS endpoint (a Lambda function URL that logs each request,
        ../evidence/deliveries/capture_lambda.py), wrapped and raw. The
        requests are compared field by field: header names and values,
        body members and their order, and each value, with ARNs, ids,
        times, signatures and hosts compared by shape. Both sides'
        signatures are verified.

    sns_real_cloud.py compare-offline --kythira URL --out DIR
        The comparison of `http` with real SNS's side taken from
        ../evidence/deliveries/deliveries.json, and Kythira's sent to a
        local endpoint: no AWS account. A check of the comparison itself.

Each AWS part makes its own resources (kythira-sns-rc-<hex>...), deletes
them at the end even after a failure, and writes what it found to DIR.
The Kythira node is given by URL with the client suite's key
(../clients/keys.txt); the AWS side uses the ambient credentials.
"""

import argparse
import base64
import http.server
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import uuid
from pathlib import Path

import boto3
from botocore.config import Config

HERE = Path(__file__).resolve().parent
EVIDENCE = HERE.parent / "evidence" / "deliveries"
sys.path.insert(0, str(EVIDENCE))

KYTHIRA_KEY = ("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")
UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
TIMESTAMP = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z"


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def kythira_client(service, url, region):
    return boto3.client(service, endpoint_url=url, region_name=region,
                        aws_access_key_id=KYTHIRA_KEY[0], aws_secret_access_key=KYTHIRA_KEY[1],
                        config=Config(retries={"max_attempts": 2}))


def string_to_sign(msg):
    if msg["Type"] == "Notification":
        keys = ["Message", "MessageId", "Subject", "Timestamp", "TopicArn", "Type"]
    else:
        keys = ["Message", "MessageId", "SubscribeURL", "Timestamp", "Token", "TopicArn", "Type"]
    return "".join("%s\n%s\n" % (k, msg[k]) for k in keys if k in msg)


def verify(msg, cert_pem):
    """Whether `msg`'s signature verifies against `cert_pem` (openssl)."""
    with tempfile.TemporaryDirectory() as d:
        cert, pub, sig, data = (os.path.join(d, n) for n in ("c.pem", "p.pem", "s", "d"))
        Path(cert).write_text(cert_pem)
        Path(sig).write_bytes(base64.b64decode(msg["Signature"]))
        Path(data).write_text(string_to_sign(msg), encoding="utf-8")
        subprocess.run(["openssl", "x509", "-in", cert, "-pubkey", "-noout", "-out", pub], check=True)
        digest = "-sha1" if msg["SignatureVersion"] == "1" else "-sha256"
        r = subprocess.run(["openssl", "dgst", digest, "-verify", pub, "-signature", sig, data],
                           capture_output=True)
        return r.returncode == 0


def fetch(url, cache):
    if url not in cache:
        with urllib.request.urlopen(url, timeout=30) as r:
            cache[url] = r.read().decode("ascii")
    return cache[url]


# ---- 1. Kythira to real SQS ----------------------------------------------


def part_sqs(args):
    tag = "kythira-sns-rc-" + uuid.uuid4().hex[:8]
    sqs = boto3.client("sqs", region_name=args.region)
    sns = kythira_client("sns", args.kythira, args.region)
    made, problems = [], []
    report = {"queues": {}, "problems": problems}
    certs = {}
    try:
        queues = {}
        for name, fifo in (("std-raw", False), ("std-wrapped", False),
                           ("fifo-raw", True), ("fifo-wrapped", True)):
            qname = "%s-%s%s" % (tag, name, ".fifo" if fifo else "")
            attrs = {"FifoQueue": "true"} if fifo else {}
            url = sqs.create_queue(QueueName=qname, Attributes=attrs)["QueueUrl"]
            made.append(url)
            arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
                "Attributes"]["QueueArn"]
            queues[name] = (url, arn)
        std = sns.create_topic(Name=tag + "-std")["TopicArn"]
        fifo = sns.create_topic(Name=tag + "-f.fifo",
                                Attributes={"FifoTopic": "true"})["TopicArn"]
        for name, (url, arn) in queues.items():
            topic = fifo if name.startswith("fifo") else std
            sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=arn, ReturnSubscriptionArn=True,
                          Attributes={"RawMessageDelivery": "true"} if name.endswith("raw") else {})
        attrs = {"colour": {"DataType": "String", "StringValue": "blue"},
                 "size": {"DataType": "Number", "StringValue": "4.5"},
                 "blob": {"DataType": "Binary", "BinaryValue": b"\x00\x01\xff"}}
        sent_std = []
        for i in range(5):
            body = "standard %d: <xml> & \"quotes\" é中" % i
            sns.publish(TopicArn=std, Message=body, MessageAttributes=attrs,
                        **({"Subject": "Subject %d" % i} if i % 2 else {}))
            sent_std.append(body)
        sent_fifo = []
        for i in range(6):
            group = "g%d" % (i % 2)
            body = "fifo %d in %s" % (i, group)
            sns.publish(TopicArn=fifo, Message=body, MessageGroupId=group,
                        MessageDeduplicationId="d%d" % i, MessageAttributes={"colour": attrs["colour"]})
            sent_fifo.append((group, body))
        # A retry inside the deduplication window must not arrive twice.
        sns.publish(TopicArn=fifo, Message=sent_fifo[0][1], MessageGroupId="g0",
                    MessageDeduplicationId="d0")

        for name, (url, _) in queues.items():
            want = len(sent_fifo) if name.startswith("fifo") else len(sent_std)
            got = drain(sqs, url, want)
            report["queues"][name] = [m["Body"] for m in got]
            raw = name.endswith("raw")
            bodies = []
            for m in got:
                if raw:
                    bodies.append(m["Body"])
                    names = set(m.get("MessageAttributes", {}))
                    expect = {"colour"} if name.startswith("fifo") else {"colour", "size", "blob"}
                    if names != expect:
                        problems.append("%s: attributes %s, expected %s" % (name, sorted(names), sorted(expect)))
                    continue
                doc = json.loads(m["Body"])
                bodies.append(doc.get("Message"))
                if doc.get("Type") != "Notification":
                    problems.append("%s: Type %r" % (name, doc.get("Type")))
                if doc.get("TopicArn") != (fifo if name.startswith("fifo") else std):
                    problems.append("%s: TopicArn %r" % (name, doc.get("TopicArn")))
                if not verify(doc, fetch(doc["SigningCertURL"], certs)):
                    problems.append("%s: signature of %r does not verify" % (name, doc.get("Message")))
            if name.startswith("fifo"):
                for g in ("g0", "g1"):
                    order = [b for b in bodies if b.endswith(" in " + g)]
                    expect = [b for grp, b in sent_fifo if grp == g]
                    if order != expect:
                        problems.append("%s: group %s arrived as %s, sent %s" % (name, g, order, expect))
            elif sorted(bodies) != sorted(sent_std):
                problems.append("%s: received %s, sent %s" % (name, sorted(bodies), sorted(sent_std)))
            log("%s: %d messages" % (name, len(got)))
        for t in (std, fifo):
            sns.delete_topic(TopicArn=t)
    finally:
        for url in made:
            try:
                sqs.delete_queue(QueueUrl=url)
            except Exception as e:  # keep deleting
                problems.append("cleanup: deleting %s: %s" % (url, e))
    report["deleted_queues"] = len(made)
    Path(args.out, "sqs.json").write_text(json.dumps(report, indent=1, ensure_ascii=False))
    for p in problems:
        log("FAIL " + p)
    return 1 if problems else 0


def drain(sqs, url, want, timeout=120):
    """Every message until `want` have come (plus a last empty receive, so
    a duplicate would be seen), deleting each."""
    got, end = [], time.time() + timeout
    while time.time() < end:
        r = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                                MessageAttributeNames=["All"], AttributeNames=["All"])
        msgs = r.get("Messages", [])
        for m in msgs:
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        got.extend(msgs)
        if not msgs and len(got) >= want:
            break
    return got


# ---- 2. one HTTP endpoint, two senders ------------------------------------

# Headers the endpoint, not the sender, sets or varies.
ENDPOINT_HEADERS = {"host", "content-length", "x-amzn-trace-id", "x-forwarded-for",
                    "x-forwarded-port", "x-forwarded-proto", "x-amzn-tls-version",
                    "x-amzn-tls-cipher-suite", "via", "connection"}
BODY_SHAPES = {
    "MessageId": UUID,
    "Timestamp": TIMESTAMP,
    "Signature": r"[A-Za-z0-9+/]+={0,2}",
    "Token": r"[0-9a-f]{64,}",
    "SigningCertURL": r"<base>/?SimpleNotificationService-[0-9a-f]{32}\.pem",
    "UnsubscribeURL": r"<base>/?\?Action=Unsubscribe&SubscriptionArn=<subscription>",
    "SubscribeURL": r"<base>/?\?Action=ConfirmSubscription&TopicArn=<topic>&Token=[0-9a-f]+",
}


class Side:
    """What one sender's deliveries are normalised with."""

    def __init__(self, name, topic, base):
        self.name, self.topic, self.base = name, topic, base.rstrip("/")
        self.subscriptions = []

    def text(self, s):
        for sub in self.subscriptions:
            s = s.replace(sub, "<subscription>")
        s = s.replace(self.topic, "<topic>")
        return s.replace(self.base, "<base>")


def header_view(cap, side):
    return {k.lower(): v for k, v in cap["headers"].items() if k.lower() not in ENDPOINT_HEADERS}


def compare_pair(label, real, kyth, rs, ks):
    """Differences between real SNS's request `real` and Kythira's `kyth`
    for the same message; `rs` and `ks` normalise each side."""
    out = []
    rh, kh = header_view(real, rs), header_view(kyth, ks)
    for k in sorted(set(rh) | set(kh)):
        if k not in kh:
            out.append("%s: header %s missing (SNS sends %r)" % (label, k, rh[k]))
        elif k not in rh:
            out.append("%s: header %s extra (%r)" % (label, k, kh[k]))
        else:
            a, b = rs.text(rh[k]), ks.text(kh[k])
            if k == "x-amz-sns-message-id":
                a, b = re.sub(UUID, "<id>", a), re.sub(UUID, "<id>", b)
            if a != b:
                out.append("%s: header %s is %r, SNS sends %r" % (label, k, b, a))
    try:
        rb, kb = json.loads(real["body"]), json.loads(kyth["body"])
    except ValueError:
        rb = kb = None
    if not isinstance(rb, dict) or not isinstance(kb, dict) or "Type" not in rb:
        # Raw: the message itself.
        if real["body"] != kyth["body"]:
            out.append("%s: raw body %r, SNS sends %r" % (label, kyth["body"][:120], real["body"][:120]))
        return out
    if list(rb) != list(kb):
        out.append("%s: members %s, SNS sends %s" % (label, list(kb), list(rb)))
    for k in rb:
        if k not in kb:
            continue
        a, b = rb[k], kb[k]
        if k in BODY_SHAPES:
            for side, v in ((rs, a), (ks, b)):
                if not re.fullmatch(BODY_SHAPES[k], side.text(v)):
                    out.append("%s: %s %r from %s does not have SNS's shape" % (label, k, v, side.name))
        elif isinstance(a, str) and isinstance(b, str):
            if rs.text(a) != ks.text(b):
                out.append("%s: %s is %r, SNS sends %r" % (label, k, ks.text(b)[:120], rs.text(a)[:120]))
        elif a != b:
            out.append("%s: %s is %r, SNS sends %r" % (label, k, b, a))
    return out


def label_of(cap):
    """(path, kind, message) identifying a delivery across the two senders."""
    kind = cap["headers"].get("x-amz-sns-message-type", "")
    try:
        body = json.loads(cap["body"])
    except ValueError:
        body = None
    if isinstance(body, dict) and "Type" in body:
        message = body.get("Message", "") if kind == "Notification" else ""
    else:
        message = cap["body"]
    path = cap["path"].split("/", 2)[-1]  # /real/wrapped -> wrapped
    return (path, kind, message)


def compare_all(real_caps, kyth_caps, rs, ks, certs):
    problems, pairs = [], 0
    for side, caps in ((rs, real_caps), (ks, kyth_caps)):
        for c in caps:
            try:
                doc = json.loads(c["body"])
            except ValueError:
                continue
            if isinstance(doc, dict) and "Signature" in doc:
                if not verify(doc, fetch(doc["SigningCertURL"], certs)):
                    problems.append("%s: signature of a %s does not verify" % (side.name, doc["Type"]))
    real = {label_of(c): c for c in real_caps}
    kyth = {label_of(c): c for c in kyth_caps}
    for key in sorted(set(real) | set(kyth)):
        name = "%s %s %r" % (key[0], key[1], key[2][:40])
        if key not in kyth:
            problems.append("%s: Kythira sent no such request" % name)
        elif key not in real:
            problems.append("%s: SNS sent no such request" % name)
        else:
            pairs += 1
            problems += compare_pair(name, real[key], kyth[key], rs, ks)
    return problems, pairs


MESSAGES = [
    {"Message": "Hello from the Kythira real-cloud run."},
    {"Message": "With attributes: <xml> & \"quotes\" and unicode é中.", "Subject": "A subject",
     "MessageAttributes": {"color": {"DataType": "String", "StringValue": "red"},
                           "size": {"DataType": "Number", "StringValue": "4.5"},
                           "blob": {"DataType": "Binary", "BinaryValue": b"\x00\x01\x02\xff"}}},
    {"MessageStructure": "json",
     "Message": json.dumps({"default": "default body", "https": "https body"})},
]


def part_http(args):
    import record_deliveries  # ../evidence/deliveries

    # CI passes the capture function's standing role (SNS_CAPTURE_ROLE_ARN),
    # so it needs no iam:CreateRole; without one a temporary role is made.
    run = record_deliveries.Run(args.region, os.environ.get("SNS_CAPTURE_ROLE_ARN") or None)
    run.tag = "kythira-sns-rc-" + uuid.uuid4().hex[:8]
    kythira = kythira_client("sns", args.kythira, args.region)
    k_topic = None
    problems = []
    try:
        run.make_role()
        run.make_function()
        r_topic = run.sns.create_topic(Name=run.tag)["TopicArn"]
        run.topics.append(r_topic)
        k_topic = kythira.create_topic(Name=run.tag)["TopicArn"]
        senders = ((run.sns, r_topic, "/real"), (kythira, k_topic, "/kythira"))
        for client, topic, prefix in senders:
            for kind in ("wrapped", "raw"):
                client.subscribe(TopicArn=topic, Protocol="https", Endpoint=run.url + prefix + "/" + kind,
                                 Attributes={"RawMessageDelivery": "true"} if kind == "raw" else {})

        def confirmations(caps):
            return {c["path"]: json.loads(c["body"]) for c in caps
                    if c["headers"].get("x-amz-sns-message-type") == "SubscriptionConfirmation"}

        caps = run.wait_for(lambda cs: len(confirmations(cs)) == 4, "four confirmations")
        subs = {}
        for path, msg in sorted(confirmations(caps).items()):
            client = run.sns if path.startswith("/real") else kythira
            arn = client.confirm_subscription(TopicArn=msg["TopicArn"], Token=msg["Token"])["SubscriptionArn"]
            subs[path] = arn
            if path.startswith("/real"):
                run.subscriptions.append((path, arn))
        time.sleep(3)
        for client, topic, _ in senders:
            for m in MESSAGES:
                client.publish(TopicArn=topic, **m)
        want = 4 + 2 * 2 * len(MESSAGES)
        caps = run.wait_for(lambda cs: len(cs) >= want, "every notification", timeout=240)
        Path(args.out, "http-captured.json").write_text(json.dumps(caps, indent=1, ensure_ascii=False))
        rs = Side("SNS", r_topic, "https://sns.%s.amazonaws.com" % args.region)
        ks = Side("Kythira", k_topic, args.kythira)
        rs.subscriptions = [a for p, a in subs.items() if p.startswith("/real")]
        ks.subscriptions = [a for p, a in subs.items() if p.startswith("/kythira")]
        real_caps = [c for c in caps if c["path"].startswith("/real/")]
        kyth_caps = [c for c in caps if c["path"].startswith("/kythira/")]
        found, pairs = compare_all(real_caps, kyth_caps, rs, ks, {})
        problems += found
        log("compared %d request pairs" % pairs)
    finally:
        if k_topic:
            try:
                kythira.delete_topic(TopicArn=k_topic)
            except Exception:
                pass
        if not run.cleanup():
            problems.append("cleanup left resources tagged " + run.tag)
    Path(args.out, "http.json").write_text(json.dumps({"problems": problems}, indent=1, ensure_ascii=False))
    for p in problems:
        log("FAIL " + p)
    return 1 if problems else 0


# ---- 3. the comparison against the checked-in recording -------------------


def part_compare_offline(args):
    """`http`'s comparison with SNS's side from deliveries.json (its /a
    topic, SignatureVersion 1) and Kythira's from a local endpoint."""
    rec = json.loads((EVIDENCE / "deliveries.json").read_text())
    captured, lock = [], threading.Lock()

    class Capture(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
            with lock:
                captured.append({"path": self.path, "method": "POST", "query": "",
                                 "headers": {k.lower(): v for k, v in self.headers.items()},
                                 "body": body})
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Capture)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = "http://127.0.0.1:%d" % server.server_address[1]
    sns = kythira_client("sns", args.kythira, "us-east-1")
    topic = sns.create_topic(Name="rc-offline-" + uuid.uuid4().hex[:6])["TopicArn"]
    subs = {}
    for kind in ("wrapped", "raw"):
        sns.subscribe(TopicArn=topic, Protocol="http", Endpoint=url + "/a/" + kind,
                      Attributes={"RawMessageDelivery": "true"} if kind == "raw" else {})
    end = time.time() + 30
    while time.time() < end:
        with lock:
            conf = [c for c in captured if c["headers"].get("x-amz-sns-message-type") == "SubscriptionConfirmation"]
        if len(conf) == 2:
            break
        time.sleep(0.2)
    for c in conf:
        d = json.loads(c["body"])
        subs[c["path"]] = sns.confirm_subscription(TopicArn=topic, Token=d["Token"])["SubscriptionArn"]
    # The recording's own messages, in its order.
    labels = ["plain", "attributes", "structure-json"]
    sns.publish(TopicArn=topic, Message="Hello from the Kythira evidence run.")
    sns.publish(TopicArn=topic, Subject="Evidence subject",
                Message="With attributes: <xml> & \"quotes\" and unicode é中.",
                MessageAttributes={"color": {"DataType": "String", "StringValue": "red"},
                                   "size": {"DataType": "Number", "StringValue": "4.5"},
                                   "blob": {"DataType": "Binary", "BinaryValue": b"\x00\x01\x02\xff"}})
    sns.publish(TopicArn=topic, MessageStructure="json",
                # Its subscriptions here are http, not https: the same body
                # under the protocol's key.
                Message=json.dumps({"default": "default body", "http": "https body", "sqs": "sqs body"}))
    end = time.time() + 30
    while time.time() < end and len(captured) < 8:
        time.sleep(0.2)
    real = [d for d in rec["deliveries"] if d["path"] in ("/a/wrapped", "/a/raw")
            and (d["label"] in labels or d["label"] == "SubscriptionConfirmation")]
    r_topic = real[0]["headers"]["x-amz-sns-topic-arn"]
    rs = Side("SNS", r_topic, "https://sns.%s.amazonaws.com" % rec["region"])
    rs.subscriptions = sorted({d["headers"]["x-amz-sns-subscription-arn"] for d in real
                               if "x-amz-sns-subscription-arn" in d["headers"]})
    ks = Side("Kythira", topic, args.kythira)
    ks.subscriptions = list(subs.values())
    certs = dict(rec.get("certificates", {}))
    problems, pairs = compare_all(real, captured, rs, ks, certs)
    # The comparison must see a difference when there is one.
    wrapped = next(c for c in captured if c["path"].endswith("/wrapped")
                   and c["headers"].get("x-amz-sns-message-type") == "Notification")
    for what, change in (
        ("a header renamed", lambda c: c["headers"].update(
            {"x-amz-sns-topicarn": c["headers"].pop("x-amz-sns-topic-arn")})),
        ("members reordered", lambda c: c.update(body=json.dumps(
            dict(reversed(list(json.loads(c["body"]).items())))))),
        ("a timestamp without milliseconds", lambda c: c.update(body=re.sub(
            r'("Timestamp" ?: ?"[^"]*?)\.\d{3}Z', r"\1Z", c["body"]))),
    ):
        broken = json.loads(json.dumps(wrapped))
        change(broken)
        others = [c for c in captured if c is not wrapped] + [broken]
        if not compare_all(real, others, rs, ks, certs)[0]:
            problems.append("the comparison missed %s" % what)
    sns.delete_topic(TopicArn=topic)
    server.shutdown()
    Path(args.out, "compare-offline.json").write_text(
        json.dumps({"pairs": pairs, "problems": problems, "kythira": captured}, indent=1, ensure_ascii=False))
    for p in problems:
        print("DIFF " + p)
    print(json.dumps({"pairs": pairs, "differences": len(problems)}))
    return 1 if problems else 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("part", choices=["sqs", "http", "compare-offline"])
    p.add_argument("--kythira", required=True, help="the Kythira SNS endpoint")
    p.add_argument("--region", default="us-east-1")
    p.add_argument("--out", required=True)
    a = p.parse_args(argv)
    os.makedirs(a.out, exist_ok=True)
    return {"sqs": part_sqs, "http": part_http, "compare-offline": part_compare_offline}[a.part](a)


if __name__ == "__main__":
    sys.exit(main())

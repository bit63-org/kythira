#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Collects signed deliveries from a Kythira SNS node for the validators.

Starts an HTTP subscriber on 127.0.0.1, subscribes it to two topics (one
signing with SignatureVersion 1, one with 2), confirms each with the token
it is sent, publishes a plain message, one with a subject and one with
MessageStructure json to each, and writes every SubscriptionConfirmation
and Notification body it received, in order, to OUT.

Usage: collect.py SNS_ENDPOINT CA OUT
"""

import http.server
import json
import sys
import threading
import time

import boto3

endpoint, ca, out = sys.argv[1:4]
received = []
lock = threading.Lock()


class Subscriber(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        with lock:
            received.append((self.path, json.loads(body)))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Subscriber)
threading.Thread(target=server.serve_forever, daemon=True).start()
url = "http://127.0.0.1:%d" % server.server_address[1]


def wait_for(predicate, what, timeout=60):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        with lock:
            got = [doc for path, doc in received if predicate(path, doc)]
        if got:
            return got
        time.sleep(0.2)
    sys.exit("no %s within %d s" % (what, timeout))


sns = boto3.client("sns", endpoint_url=endpoint, verify=ca)
topics = {}
for version in ("1", "2"):
    arn = sns.create_topic(Name="validators-v" + version,
                           Attributes={"SignatureVersion": version})["TopicArn"]
    topics[version] = arn
    sns.subscribe(TopicArn=arn, Protocol="http", Endpoint="%s/v%s" % (url, version))
    path = "/v" + version
    token = wait_for(lambda p, d, path=path: p == path and d["Type"] == "SubscriptionConfirmation",
                     "confirmation on " + path)[0]["Token"]
    sns.confirm_subscription(TopicArn=arn, Token=token)

for version, arn in topics.items():
    sns.publish(TopicArn=arn, Message="plain v" + version)
    sns.publish(TopicArn=arn, Message="with a subject v" + version, Subject="A subject")
    sns.publish(TopicArn=arn, MessageStructure="json",
                Message=json.dumps({"default": "structured v" + version, "http": "for http v" + version}))
    wait_for(lambda p, d, v=version: p == "/v" + v and d.get("Message") == "for http v" + v,
             "the last notification on /v" + version)

with lock:
    docs = [doc for _, doc in received]
for arn in topics.values():
    sns.delete_topic(TopicArn=arn)
with open(out, "w") as f:
    json.dump(docs, f, indent=1)
kinds = sorted({(d["Type"], d["SignatureVersion"]) for d in docs})
print("collected %d deliveries: %s" % (len(docs), kinds))
if len(docs) != 8:
    sys.exit("expected 8 deliveries (2 confirmations, 6 notifications), got %d" % len(docs))

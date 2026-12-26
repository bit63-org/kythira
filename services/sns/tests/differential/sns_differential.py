#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Differential test of Kythira's SNS API against recordings of Amazon SNS.

.kiro/specs/sns-compatible-notifications/ task 12 (Requirement 12.4), the
CI part: a seeded, reproducible operation mix is run once against real SNS
and its normalised answers are written to a recording; CI replays the same
mix against sns_node and compares it step by step. The shape is the SQS
differential's (services/sqs/tests/differential/).

    sns_differential.py run --real-aws --seed N --steps M --out FILE
    sns_differential.py run --endpoint URL --seed N --steps M --out FILE
    sns_differential.py compare --endpoint URL --recording FILE|DIR [--allow FILE]
    sns_differential.py self-check --endpoints URL,URL --seed N --steps M

The mix asks the API questions only, never about deliveries: they are
compared by the real-cloud bundle (../real_cloud/), where a real endpoint
receives them. Its subscriptions are SQS ones to a queue ARN in the
caller's account that never exists: SNS confirms them at once, and what it
publishes to them goes nowhere. Nothing is sent to an HTTP or e-mail
endpoint, so a run sends nothing outside the account.

- ARNs, account ids and the region are replaced in every string (the
  account and region are learnt from the first topic ARN), and each
  subscription ARN becomes <sub-N> in the order the mix made them.
- Message ids, sequence numbers, request ids and next tokens become
  placeholders. So do subscription counts, which SNS updates eventually,
  and the caller's principal, which differs by credential.
- ListTopics and ListSubscriptions are account-wide: only the run's own
  entries are kept, sorted.
- An error compares as its code and HTTP status. Its message is a note,
  and fails only with --strict-messages.

A comparison stops at the first step whose request differs. Each run makes
its own topics (kythira-diff-<seed>-<hex>...) and deletes them and its
subscriptions at the end, even after a failure.

--real-aws talks to SNS with the ambient credentials (AWS_PROFILE etc.). A
run is a few hundred requests, inside SNS's free tier, but it touches a
real account, so it needs Clark's go each time.
"""

import argparse
import base64
import hashlib
import json
import os
import random
import re
import sys
import time

TOOL_VERSION = 1
TOPIC_PREFIX = "kythira-diff"
# Fields whose value differs between any two runs.
PLACEHOLDERS = {
    "MessageId": "<message-id>",
    "SequenceNumber": "<sequence>",
    "NextToken": "<next>",
    "SubscriptionsConfirmed": "<count>",
    "SubscriptionsPending": "<count>",
    "SubscriptionsDeleted": "<count>",
    "SubscriptionPrincipal": "<principal>",
}
ARN_SUB = re.compile(r"(arn:aws:sns:[a-z0-9-]+:\d{12}:[A-Za-z0-9_.-]+):([0-9a-f-]{36})")


# ---- normalising ---------------------------------------------------------


class Normaliser:
    """Turns one run's raw answers into comparable values."""

    def __init__(self):
        self.replace = []  # (text, placeholder), longest first
        self.subs = {}  # subscription id -> <sub-N>

    def learn(self, text, placeholder):
        if text and all(t != text for t, _ in self.replace):
            self.replace.append((text, placeholder))
            self.replace.sort(key=lambda p: -len(p[0]))

    def learn_arn(self, arn):
        """Account and region from a topic ARN."""
        parts = arn.split(":")
        if len(parts) >= 6:
            self.learn(":%s:%s:" % (parts[3], parts[4]), ":<region>:<account>:")
            self.learn(parts[4], "<account>")

    def text(self, s):
        # Subscription ids first: they sit inside topic ARNs' text.
        def sub(m):
            if m.group(2) not in self.subs:
                self.subs[m.group(2)] = "<sub-%d>" % len(self.subs)
            return m.group(1) + ":" + self.subs[m.group(2)]

        s = ARN_SUB.sub(sub, s)
        for t, p in self.replace:
            s = s.replace(t, p)
        return s

    def value(self, v, key=None):
        if isinstance(v, dict):
            return {k: self.value(x, k) for k, x in sorted(v.items()) if k != "ResponseMetadata"}
        if isinstance(v, list):
            return [self.value(x) for x in v]
        if v is None:
            return None
        if key in PLACEHOLDERS:
            return PLACEHOLDERS[key]
        if isinstance(v, (bytes, bytearray)):
            return "b64:" + base64.b64encode(bytes(v)).decode()
        if isinstance(v, str):
            if key in ("Policy", "DeliveryPolicy", "EffectiveDeliveryPolicy", "FilterPolicy",
                       "RedrivePolicy", "ArchivePolicy", "DataProtectionPolicy"):
                # JSON documents compare as values: SNS's spacing and key
                # order are not part of the contract.
                try:
                    return self.value(json.loads(v))
                except ValueError:
                    pass
            return self.text(v)
        return v

    def error(self, e):
        r = e.response
        return {
            "error": r.get("Error", {}).get("Code", "?"),
            "status": r.get("ResponseMetadata", {}).get("HTTPStatusCode"),
            "message": self.text(r.get("Error", {}).get("Message", "") or ""),
        }


# ---- the operation mix ---------------------------------------------------


class Mix:
    """Runs the seeded mix against one client, recording normalised steps."""

    def __init__(self, client, seed, steps, prefix):
        self.c = client
        self.rng = random.Random(seed)
        self.n_steps = steps
        self.prefix = prefix
        self.norm = Normaliser()
        self.norm.learn(prefix, "<prefix>")
        self.steps = []
        self.topics = {}  # role -> arn
        self.subs = []  # arns, oldest first
        self.counter = 0

    # -- plumbing

    def call(self, op, **req):
        """One request; returns (raw response or None, normalised answer)."""
        try:
            raw = getattr(self.c, op)(**req)
            return raw, self.norm.value(raw)
        except Exception as e:  # botocore ClientError, without importing it
            if not hasattr(e, "response"):
                raise
            return None, self.norm.error(e)

    def record(self, op, request, response):
        self.steps.append({"op": op, "request": symbolic(request, self.norm), "response": response})

    def step(self, op, **req):
        raw, ans = self.call(op, **req)
        self.record(op, req, ans)
        return raw

    def body(self, tag):
        self.counter += 1
        return "%s-%d-%s" % (tag, self.counter, self.rng.choice(["a", "bb", "ü", "line\nbreak", "{}"]))

    def queue_arn(self, fifo=False):
        """A queue ARN in the caller's account that never exists; a FIFO
        topic takes FIFO queues only."""
        return "%s:sqs:%s:%s:%s-q%d%s" % (self.arn_head, self.region, self.account, self.prefix,
                                           self.rng.randint(0, 2), ".fifo" if fifo else "")

    def attrs(self):
        out = {}
        for _ in range(self.rng.randint(0, 3)):
            kind = self.rng.choice(["String", "Number", "Binary", "String.Array", "String.custom"])
            name = "a%d" % self.rng.randint(0, 9)
            if kind == "Number":
                out[name] = {"DataType": kind, "StringValue": str(self.rng.randint(-5, 1000))}
            elif kind == "Binary":
                out[name] = {"DataType": kind, "BinaryValue": bytes(self.rng.randint(0, 255) for _ in range(3))}
            elif kind == "String.Array":
                out[name] = {"DataType": kind, "StringValue": json.dumps(["x", 1, True])}
            else:
                out[name] = {"DataType": kind, "StringValue": self.rng.choice(["x", "blue", "ünï"])}
        return out

    # -- setup and teardown

    def setup(self):
        names = {"std": self.prefix + "-std", "fifo": self.prefix + "-f.fifo"}
        raw, _ = self.call("create_topic", Name=names["std"])
        if raw is None:
            raise SystemExit("cannot create " + names["std"])
        arn = raw["TopicArn"]
        self.norm.learn_arn(arn)
        parts = arn.split(":")
        self.arn_head, self.region, self.account = ":".join(parts[:2]), parts[3], parts[4]
        self.topics["std"] = arn
        self.record("create_topic", {"Name": names["std"]}, self.norm.value(raw))
        raw = self.step("create_topic", Name=names["fifo"],
                        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "false"})
        if raw is None:
            raise SystemExit("cannot create " + names["fifo"])
        self.topics["fifo"] = raw["TopicArn"]
        # The same name again answers the same ARN; other attributes are refused.
        self.step("create_topic", Name=names["std"])
        self.step("create_topic", Name=names["std"], Attributes={"FifoTopic": "true"})
        self.step("create_topic", Name=names["fifo"], Attributes={"FifoTopic": "true"})

    def teardown(self):
        for arn in reversed(self.subs):
            try:
                self.c.unsubscribe(SubscriptionArn=arn)
            except Exception:
                pass
        for arn in self.topics.values():
            try:
                self.c.delete_topic(TopicArn=arn)
            except Exception:
                pass

    # -- the moves

    def m_topic_attributes(self):
        role = self.rng.choice(["std", "fifo"])
        arn = self.topics[role]
        name, value = self.rng.choice([
            ("DisplayName", self.rng.choice(["shown", "", "ü" * 3])),
            ("SignatureVersion", self.rng.choice(["1", "2", "3"])),
            ("TracingConfig", self.rng.choice(["PassThrough", "Active", "Sometimes"])),
            ("ContentBasedDeduplication", self.rng.choice(["true", "false", "maybe"])),
            ("FifoTopic", self.rng.choice(["true", "false"])),
            ("DeliveryPolicy", self.rng.choice([
                json.dumps({"http": {"defaultHealthyRetryPolicy": {
                    "minDelayTarget": 5, "maxDelayTarget": 30, "numRetries": 4}}}),
                "{not json",
            ])),
            ("NoSuchAttribute", "1"),
        ])
        self.step("set_topic_attributes", TopicArn=arn, AttributeName=name, AttributeValue=value)
        # Put the ones later moves depend on back.
        if name == "ContentBasedDeduplication" and role == "fifo":
            self.step("set_topic_attributes", TopicArn=arn, AttributeName=name, AttributeValue="false")
        if name == "SignatureVersion":
            self.step("set_topic_attributes", TopicArn=arn, AttributeName=name, AttributeValue="1")
        self.step("get_topic_attributes", TopicArn=arn)

    def m_publish(self):
        arn = self.topics["std"]
        req = {"TopicArn": arn, "Message": self.body("p")}
        shape = self.rng.randrange(8)
        if shape == 0:
            req["Subject"] = self.rng.choice(["subject", "s" * 100, "s" * 101, "two\nlines", ""])
        elif shape == 1:
            req["MessageStructure"] = "json"
            req["Message"] = self.rng.choice([
                json.dumps({"default": "d", "sqs": "q"}),
                json.dumps({"sqs": "no default"}),
                "not json",
            ])
        elif shape == 2:
            req["MessageAttributes"] = self.rng.choice([
                {"n": {"DataType": "Number", "StringValue": "abc"}},
                {"e": {"DataType": "String", "StringValue": ""}},
                {"AWS.x": {"DataType": "String", "StringValue": "v"}},
                {"t": {"DataType": "Strange", "StringValue": "v"}},
                {"a": {"DataType": "String.Array", "StringValue": "[not"}},
            ])
        elif shape == 3:
            req["Message"] = ""
        a = self.attrs()
        if a and "MessageAttributes" not in req:
            req["MessageAttributes"] = a
        self.step("publish", **req)

    def m_fifo(self):
        arn = self.topics["fifo"]
        for _ in range(self.rng.randint(1, 4)):
            self.counter += 1
            req = {"TopicArn": arn, "Message": self.body("f")}
            shape = self.rng.randrange(6)
            if shape != 0:
                req["MessageGroupId"] = "g%d" % self.rng.randint(0, 2)
            if shape != 1:
                req["MessageDeduplicationId"] = "d%d" % self.counter
            if shape == 2:
                req["MessageDeduplicationId"] = "bad id!"
            self.step("publish", **req)
            if shape > 2 and self.rng.random() < 0.3:
                # A retry inside the window answers the first message's id.
                self.step("publish", **req)

    def m_batch(self):
        fifo = self.rng.random() < 0.4
        arn = self.topics["fifo" if fifo else "std"]
        n = self.rng.randint(1, 10)
        entries = []
        for i in range(n):
            self.counter += 1
            e = {"Id": "e%d" % i, "Message": self.body("b")}
            if fifo:
                e["MessageGroupId"] = "g%d" % self.rng.randint(0, 2)
                e["MessageDeduplicationId"] = "bd%d" % self.counter
            if self.rng.random() < 0.3:
                e["MessageAttributes"] = self.attrs() or {"k": {"DataType": "String", "StringValue": "v"}}
            entries.append(e)
        shape = self.rng.randrange(6)
        if shape == 0:
            entries[-1]["Id"] = entries[0]["Id"]
        elif shape == 1:
            entries = [dict(entries[0], Id="x%d" % i) for i in range(11)]
        elif shape == 2:
            entries = []
        elif shape == 3:
            # An entry the topic refuses on its own.
            entries[-1]["MessageAttributes"] = {"n": {"DataType": "Number", "StringValue": "abc"}}
        elif shape == 4 and fifo:
            del entries[-1]["MessageGroupId"]
        self.step("publish_batch", TopicArn=arn, PublishBatchRequestEntries=entries)

    def m_subscribe(self):
        role = self.rng.choice(["std", "fifo"])
        arn = self.topics[role]
        attrs = {}
        if self.rng.random() < 0.5:
            attrs["RawMessageDelivery"] = self.rng.choice(["true", "false"])
        if self.rng.random() < 0.5:
            attrs["FilterPolicy"] = self.rng.choice([
                json.dumps({"colour": ["blue", {"prefix": "re"}]}),
                json.dumps({"n": [{"numeric": [">", 1, "<=", 5]}]}),
                json.dumps({"x": "not a list"}),
                "{not json",
            ])
            if self.rng.random() < 0.5:
                attrs["FilterPolicyScope"] = self.rng.choice(["MessageBody", "MessageAttributes", "Body"])
        fifo = role == "fifo"
        req = {"TopicArn": arn, "Protocol": "sqs", "Endpoint": self.queue_arn(fifo),
               "ReturnSubscriptionArn": True}
        if attrs:
            req["Attributes"] = attrs
        raw = self.step("subscribe", **req)
        if raw and raw.get("SubscriptionArn", "").startswith("arn:"):
            sub = raw["SubscriptionArn"]
            if sub not in self.subs:
                self.subs.append(sub)
            self.step("get_subscription_attributes", SubscriptionArn=sub)
            name, value = self.rng.choice([
                ("RawMessageDelivery", "true"),
                ("FilterPolicy", json.dumps({"k": ["v"]})),
                ("FilterPolicyScope", "MessageBody"),
                ("RedrivePolicy", json.dumps({"deadLetterTargetArn": self.queue_arn(fifo)})),
                ("Endpoint", "not settable"),
            ])
            self.step("set_subscription_attributes", SubscriptionArn=sub, AttributeName=name,
                      AttributeValue=value)
            self.step("get_subscription_attributes", SubscriptionArn=sub)
        self.step_list_subscriptions(arn)
        if self.subs and self.rng.random() < 0.4:
            gone = self.subs.pop(0)
            self.step("unsubscribe", SubscriptionArn=gone)
            self.step("get_subscription_attributes", SubscriptionArn=gone)

    def step_list_subscriptions(self, arn):
        raw, ans = self.call("list_subscriptions_by_topic", TopicArn=arn)
        if raw is not None:
            ans = dict(ans)
            ans["Subscriptions"] = sorted(ans.get("Subscriptions", []),
                                          key=lambda s: json.dumps(s, sort_keys=True))
        self.record("list_subscriptions_by_topic", {"TopicArn": arn}, ans)

    def m_tags(self):
        arn = self.topics[self.rng.choice(["std", "fifo"])]
        k = "t%d" % self.rng.randint(0, 3)
        shape = self.rng.randrange(5)
        if shape <= 1:
            self.step("tag_resource", ResourceArn=arn,
                      Tags=[{"Key": k, "Value": self.rng.choice(["v", "", "x" * 256])}])
        elif shape == 2:
            self.step("untag_resource", ResourceArn=arn, TagKeys=[k])
        elif shape == 3:
            self.step("tag_resource", ResourceArn=arn, Tags=[{"Key": "aws:reserved", "Value": "v"}])
        else:
            self.step("tag_resource", ResourceArn=arn,
                      Tags=[{"Key": "many%d" % i, "Value": "v"} for i in range(51)])
        self.step("list_tags_for_resource", ResourceArn=arn)

    def m_errors(self):
        std, fifo = self.topics["std"], self.topics["fifo"]
        missing = std + "-missing"
        choice = self.rng.randrange(13)
        if choice == 0:
            self.step("get_topic_attributes", TopicArn=missing)
        elif choice == 1:
            self.step("get_topic_attributes", TopicArn="not-an-arn")
        elif choice == 2:
            self.step("publish", TopicArn=missing, Message="m")
        elif choice == 3:
            self.step("subscribe", TopicArn=std, Protocol="carrier-pigeon", Endpoint="x")
        elif choice == 4:
            self.step("subscribe", TopicArn=std, Protocol="sqs", Endpoint="not-an-arn")
        elif choice == 5:
            self.step("create_topic", Name="bad name!")
        elif choice == 6:
            self.step("create_topic", Name=self.prefix + "-nofifo.fifo")
        elif choice == 7:
            self.step("get_subscription_attributes", SubscriptionArn=std + ":" + "0" * 8 + "-0000-0000-0000-" + "0" * 12)
        elif choice == 8:
            self.step("publish", TopicArn=std, Message="m", MessageGroupId="g")
        elif choice == 9:
            self.step("publish", TopicArn=fifo, Message="x" * 262145, MessageGroupId="g",
                      MessageDeduplicationId="big")
        elif choice == 10:
            self.step("confirm_subscription", TopicArn=std, Token="not-a-token")
        elif choice == 11:
            self.step("subscribe", TopicArn=fifo, Protocol="sqs", Endpoint=self.queue_arn())
        else:
            self.step("delete_topic", TopicArn=missing)

    def m_list(self):
        raw, ans = self.call("list_topics")
        if raw is not None:
            mine = sorted(t["TopicArn"] for t in raw.get("Topics", []) if self.prefix in t["TopicArn"])
            ans = {"Topics": [self.norm.text(t) for t in mine]}
        self.record("list_topics", {}, ans)

    def run(self):
        moves = [(self.m_topic_attributes, 3), (self.m_publish, 4), (self.m_fifo, 3),
                 (self.m_batch, 3), (self.m_subscribe, 3), (self.m_tags, 2),
                 (self.m_errors, 4), (self.m_list, 1)]
        bag = [m for m, w in moves for _ in range(w)]
        try:
            self.setup()
            while len(self.steps) < self.n_steps:
                self.rng.choice(bag)()
            # Deleting a topic takes its subscriptions; a second delete is
            # not an error.
            self.step("delete_topic", TopicArn=self.topics["std"])
            self.step("delete_topic", TopicArn=self.topics["std"])
            self.step("get_topic_attributes", TopicArn=self.topics["std"])
        finally:
            self.teardown()
        return self.steps


def symbolic(req, n):
    """A request as recorded: long values summarised, ARNs normalised."""
    if isinstance(req, dict):
        return {k: symbolic(v, n) for k, v in sorted(req.items())}
    if isinstance(req, list):
        return [symbolic(v, n) for v in req]
    if isinstance(req, (bytes, bytearray)):
        return "b64:" + base64.b64encode(bytes(req)).decode()
    if isinstance(req, str):
        if len(req) > 300:
            return {"$text": len(req), "sha256": hashlib.sha256(req.encode()).hexdigest()}
        return n.text(req)
    return req


# ---- comparing -----------------------------------------------------------


# Batch answers whose entries SNS lists in no particular order: compared as
# sets, sorted by Id.
UNORDERED = {"Successful", "Failed"}


def by_id(xs):
    if isinstance(xs, list) and all(isinstance(x, dict) and "Id" in x for x in xs):
        return sorted(xs, key=lambda x: x["Id"])
    return xs


def diff(a, b, path=""):
    """Paths where `a` (the recording) and `b` differ."""
    if isinstance(a, dict) and isinstance(b, dict):
        a = {k: by_id(v) if k in UNORDERED else v for k, v in a.items()}
        b = {k: by_id(v) if k in UNORDERED else v for k, v in b.items()}
        out = []
        for k in sorted(set(a) | set(b)):
            p = path + "." + k if path else k
            if k not in a:
                out.append((p, "<absent>", b[k]))
            elif k not in b:
                out.append((p, a[k], "<absent>"))
            else:
                out += diff(a[k], b[k], p)
        return out
    if isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            return [(path + ".length", len(a), len(b))]
        out = []
        for i, (x, y) in enumerate(zip(a, b)):
            out += diff(x, y, "%s[%d]" % (path, i))
        return out
    return [] if a == b else [(path, a, b)]


def allowed_path(path, pattern):
    """`pattern` matches `path` with [n] indexes written as [*]."""
    return re.sub(r"\[\d+\]", "[*]", path) == pattern


def recorder_refused(response):
    """Whether IAM refused the recording's credentials the call: an
    AuthorizationError naming an identity or boundary policy, which SNS
    raises for the caller's permissions, not for the request."""
    return (response.get("error") == "AuthorizationError"
            and ("identity-based policy" in response.get("message", "")
                 or "permissions boundary" in response.get("message", "")))


def compare(recorded, got, allow=(), strict_messages=False):
    """(failures, notes) comparing two step lists."""
    failures, notes = [], []
    for i, (a, b) in enumerate(zip(recorded, got)):
        where = "step %d %s" % (i, a["op"])
        if a["op"] != b["op"] or a["request"] != b["request"]:
            failures.append("%s: requests diverge (recorded %s, got %s %s); stopping" % (
                where, json.dumps(a["request"])[:200], b["op"], json.dumps(b["request"])[:200]))
            return failures, notes
        if recorder_refused(a["response"]):
            # The recording's own credentials were refused (the CI role
            # may only touch its own names): this says nothing about SNS.
            notes.append("%s: refused to the recording's credentials; not compared" % where)
            continue
        for path, x, y in diff(a["response"], b["response"]):
            line = "%s: %s recorded %s, got %s" % (where, path, json.dumps(x)[:160], json.dumps(y)[:160])
            if any(x_["op"] == a["op"] and allowed_path(path, x_["path"]) for x_ in allow):
                notes.append("allowed " + line)
            elif path.endswith("message") and not strict_messages:
                notes.append(line)
            else:
                failures.append(line)
    if len(recorded) != len(got):
        failures.append("step counts differ: recorded %d, got %d" % (len(recorded), len(got)))
    return failures, notes


# ---- the command line ----------------------------------------------------


def make_client(endpoint, region):
    import boto3
    from botocore.config import Config

    # parameter_validation off: the mix sends what SNS must refuse itself.
    cfg = Config(retries={"max_attempts": 1}, parameter_validation=False,
                 connect_timeout=5, read_timeout=30)
    if endpoint:
        return boto3.client("sns", endpoint_url=endpoint, region_name=region, config=cfg)
    return boto3.client("sns", region_name=region, config=cfg)


def run_mix(endpoint, region, seed, steps):
    prefix = "%s-%d-%s" % (TOPIC_PREFIX, seed, os.urandom(3).hex())
    return Mix(make_client(endpoint, region), seed, steps, prefix).run()


def recordings(path):
    """`path` itself, or every aws-seed-*.json in the directory `path`."""
    if not os.path.isdir(path):
        return [path]
    found = sorted(os.path.join(path, f) for f in os.listdir(path)
                   if f.startswith("aws-seed-") and f.endswith(".json"))
    if not found:
        raise SystemExit("no aws-seed-*.json recordings in " + path)
    return found


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--endpoint")
    r.add_argument("--real-aws", action="store_true")
    r.add_argument("--region", default="us-east-1")
    r.add_argument("--seed", type=int, required=True)
    r.add_argument("--steps", type=int, default=150)
    r.add_argument("--out", required=True)
    c = sub.add_parser("compare")
    c.add_argument("--endpoint", required=True)
    c.add_argument("--region", default="us-east-1")
    c.add_argument("--recording", required=True)
    c.add_argument("--allow")
    c.add_argument("--strict-messages", action="store_true")
    s = sub.add_parser("self-check")
    s.add_argument("--endpoints", required=True)
    s.add_argument("--region", default="us-east-1")
    s.add_argument("--seed", type=int, default=7)
    s.add_argument("--steps", type=int, default=80)
    a = p.parse_args(argv)

    if a.cmd == "run":
        if bool(a.endpoint) == a.real_aws:
            p.error("give exactly one of --endpoint or --real-aws")
        steps = run_mix(a.endpoint, a.region, a.seed, a.steps)
        import botocore

        rec = {"version": TOOL_VERSION, "seed": a.seed, "steps_requested": a.steps,
               "target": "aws" if a.real_aws else "endpoint", "region": a.region,
               "botocore": botocore.__version__, "recorded_at": int(time.time()), "steps": steps}
        with open(a.out, "w") as f:
            json.dump(rec, f, indent=1, sort_keys=True, ensure_ascii=False)
            f.write("\n")
        print(json.dumps({"steps": len(steps), "out": a.out}))
        return 0
    if a.cmd == "compare":
        allow = []
        if a.allow:
            with open(a.allow) as f:
                allow = json.load(f)
        failures, notes = [], []
        for path in recordings(a.recording):
            with open(path) as f:
                rec = json.load(f)
            got = run_mix(a.endpoint, a.region, rec["seed"], rec["steps_requested"])
            fs, ns = compare(rec["steps"], got, allow, a.strict_messages)
            name = os.path.basename(path)
            failures += ["%s %s" % (name, x) for x in fs]
            notes += ["%s %s" % (name, x) for x in ns]
    else:
        e1, e2 = a.endpoints.split(",")[:2]
        first = run_mix(e1, a.region, a.seed, a.steps)
        second = run_mix(e2, a.region, a.seed, a.steps)
        failures, notes = compare(first, second, (), True)
    for n in notes:
        print("note: " + n)
    for f in failures:
        print("FAIL: " + f, file=sys.stderr)
    print(json.dumps({"failures": len(failures), "notes": len(notes)}))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

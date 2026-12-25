#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""The fan-out scenario (README.md) through boto3: SNS topics delivering to
SQS queues, checked on the queues.

Usage: boto3_suite.py SNS_ENDPOINT SQS_ENDPOINT
"""

import json
import sys
import time

import boto3

PREFIX = "suite-boto3"
DEADLINE_S = 30

sns = boto3.client("sns", endpoint_url=sys.argv[1])
sqs = boto3.client("sqs", endpoint_url=sys.argv[2])


def check(ok, what):
    if not ok:
        sys.exit(f"boto3 suite: {what}")


def queue(name, **attrs):
    url = sqs.create_queue(QueueName=name, Attributes=attrs)["QueueUrl"]
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    return url, arn


def allow(url, arn, topic):
    """The queue policy real SQS needs before SNS may send to it."""
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})


def drain(url, want, wait_s=DEADLINE_S):
    """Receives until `want` messages arrived (deleting each) or `wait_s` passed."""
    got = []
    end = time.monotonic() + wait_s
    while len(got) < want and time.monotonic() < end:
        out = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
                                  MessageAttributeNames=["All"])
        for m in out.get("Messages", []):
            got.append(m)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


def attr(name, value, kind="String"):
    return {name: {"DataType": kind, "StringValue": value}}


raw_url, raw_arn = queue(f"{PREFIX}-raw")
env_url, env_arn = queue(f"{PREFIX}-env")
fifo_url, fifo_arn = queue(f"{PREFIX}.fifo", FifoQueue="true", ContentBasedDeduplication="true")

topic = sns.create_topic(Name=PREFIX)["TopicArn"]
fifo = sns.create_topic(Name=f"{PREFIX}.fifo", Attributes={
    "FifoTopic": "true", "ContentBasedDeduplication": "true"})["TopicArn"]
allow(raw_url, raw_arn, topic)
allow(env_url, env_arn, topic)
allow(fifo_url, fifo_arn, fifo)

raw_sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=raw_arn, Attributes={
    "RawMessageDelivery": "true", "FilterPolicy": json.dumps({"color": ["blue"]})},
    ReturnSubscriptionArn=True)["SubscriptionArn"]
env_sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=env_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
fifo_sub = sns.subscribe(TopicArn=fifo, Protocol="sqs", Endpoint=fifo_arn,
                         Attributes={"RawMessageDelivery": "true"},
                         ReturnSubscriptionArn=True)["SubscriptionArn"]
subs = {s["SubscriptionArn"] for s in
        sns.list_subscriptions_by_topic(TopicArn=topic)["Subscriptions"]}
check(subs == {raw_sub, env_sub}, f"subscriptions {subs}")
check(sns.get_subscription_attributes(SubscriptionArn=raw_sub)["Attributes"][
    "RawMessageDelivery"] == "true", "raw delivery attribute")

ids = {
    "one": sns.publish(TopicArn=topic, Message="one",
                       MessageAttributes=attr("color", "blue"))["MessageId"],
    "two": sns.publish(TopicArn=topic, Message="two",
                       MessageAttributes=attr("color", "red"))["MessageId"],
    "three": sns.publish(TopicArn=topic, Message="three", Subject="greeting")["MessageId"],
}
batch = sns.publish_batch(TopicArn=topic, PublishBatchRequestEntries=[
    {"Id": "four", "Message": "four", "MessageAttributes": attr("color", "blue")},
    {"Id": "five", "Message": "five",
     "MessageAttributes": {**attr("color", "blue"), **attr("count", "5", "Number")}},
])
check(len(batch["Successful"]) == 2 and not batch.get("Failed"), f"batch {batch}")
ids.update({e["Id"]: e["MessageId"] for e in batch["Successful"]})

# The raw queue: only the blue ones, bodies as published, the attributes
# as SQS message attributes.
raw = {m["Body"]: m for m in drain(raw_url, 3)}
check(set(raw) == {"one", "four", "five"}, f"raw queue got {sorted(raw)}")
for m in raw.values():
    check(m["MessageAttributes"]["color"]["StringValue"] == "blue", f"raw attributes {m}")
five = raw["five"]["MessageAttributes"]["count"]
check(five["DataType"] == "Number" and five["StringValue"] == "5", f"raw number {five}")

# The envelope queue: every message, in SNS's JSON notification.
env = {}
for m in drain(env_url, 5):
    n = json.loads(m["Body"])
    env[n["Message"]] = n
check(set(env) == set(ids), f"envelope queue got {sorted(env)}")
for body, n in env.items():
    check(n["Type"] == "Notification" and n["TopicArn"] == topic, f"envelope {n}")
    check(n["MessageId"] == ids[body], f"message id {n['MessageId']} != {ids[body]}")
    for field in ("Timestamp", "SignatureVersion", "Signature", "SigningCertURL",
                  "UnsubscribeURL"):
        check(n.get(field), f"envelope lacks {field}: {n}")
check(env["three"].get("Subject") == "greeting", f"subject {env['three']}")
check(env["one"]["MessageAttributes"]["color"] == {"Type": "String", "Value": "blue"},
      f"envelope attributes {env['one']}")
check("Subject" not in env["one"], "a subject nobody set")

# FIFO: one group in order, the repeated body deduplicated.
for body in ("f-1", "f-2", "f-1", "f-3"):
    sns.publish(TopicArn=fifo, Message=body, MessageGroupId="g1")
got = [m["Body"] for m in drain(fifo_url, 3)]
check(got == ["f-1", "f-2", "f-3"], f"fifo queue got {got}")

# Unsubscribed, the raw queue hears nothing more; the envelope queue still
# does, and hearing it there means the publish was delivered.
sns.unsubscribe(SubscriptionArn=raw_sub)
six = sns.publish(TopicArn=topic, Message="six", MessageAttributes=attr("color", "blue"))
got = [json.loads(m["Body"])["MessageId"] for m in drain(env_url, 1)]
check(got == [six["MessageId"]], f"after unsubscribe the envelope queue got {got}")
left = drain(raw_url, 1, 3) + drain(fifo_url, 1, 3)
check(not left, f"left over {left}")

for t in (topic, fifo):
    sns.delete_topic(TopicArn=t)
arns = {t["TopicArn"] for t in sns.list_topics()["Topics"]}
check(topic not in arns and fifo not in arns, "topics still listed after delete")
for u in (raw_url, env_url, fifo_url):
    sqs.delete_queue(QueueUrl=u)
print("boto3 suite passed")

// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The fan-out scenario (../README.md) through the AWS SDK for JavaScript
// v3: SNS topics delivering to SQS queues, checked on the queues.
// Usage: node suite.mjs SNS_ENDPOINT SQS_ENDPOINT

import assert from "node:assert/strict";
import * as sns from "@aws-sdk/client-sns";
import * as sqs from "@aws-sdk/client-sqs";

const PREFIX = "suite-js";
const WAIT_MS = 30_000;

const tc = new sns.SNSClient({ endpoint: process.argv[2], region: "us-east-1" });
const qc = new sqs.SQSClient({ endpoint: process.argv[3], region: "us-east-1" });
const t = (Cmd, input) => tc.send(new Cmd(input));
const q = (Cmd, input) => qc.send(new Cmd(input));

const queue = async (name, Attributes) => {
  const { QueueUrl: url } = await q(sqs.CreateQueueCommand, { QueueName: name, Attributes });
  const { Attributes: a } = await q(sqs.GetQueueAttributesCommand, {
    QueueUrl: url, AttributeNames: ["QueueArn"],
  });
  return [url, a.QueueArn];
};

// The queue policy real SQS needs before SNS may send to it.
const allow = (url, arn, topic) => q(sqs.SetQueueAttributesCommand, {
  QueueUrl: url,
  Attributes: {
    Policy: JSON.stringify({
      Version: "2012-10-17",
      Statement: [{
        Effect: "Allow", Principal: { Service: "sns.amazonaws.com" },
        Action: "sqs:SendMessage", Resource: arn,
        Condition: { ArnEquals: { "aws:SourceArn": topic } },
      }],
    }),
  },
});

// Receives until `want` messages arrived (deleting each) or `waitMs` passed.
const drain = async (url, want, waitMs = WAIT_MS) => {
  const got = [];
  const end = Date.now() + waitMs;
  while (got.length < want && Date.now() < end) {
    const out = await q(sqs.ReceiveMessageCommand, {
      QueueUrl: url, MaxNumberOfMessages: 10, WaitTimeSeconds: 1, MessageAttributeNames: ["All"],
    });
    for (const m of out.Messages ?? []) {
      got.push(m);
      await q(sqs.DeleteMessageCommand, { QueueUrl: url, ReceiptHandle: m.ReceiptHandle });
    }
  }
  return got;
};

const attr = (value, DataType = "String") => ({ DataType, StringValue: value });
const blue = { color: attr("blue") };

const [rawUrl, rawArn] = await queue(`${PREFIX}-raw`);
const [envUrl, envArn] = await queue(`${PREFIX}-env`);
const [fifoUrl, fifoArn] = await queue(`${PREFIX}.fifo`,
  { FifoQueue: "true", ContentBasedDeduplication: "true" });

const { TopicArn: topic } = await t(sns.CreateTopicCommand, { Name: PREFIX });
const { TopicArn: fifo } = await t(sns.CreateTopicCommand, {
  Name: `${PREFIX}.fifo`, Attributes: { FifoTopic: "true", ContentBasedDeduplication: "true" },
});
await allow(rawUrl, rawArn, topic);
await allow(envUrl, envArn, topic);
await allow(fifoUrl, fifoArn, fifo);

const subscribe = async (TopicArn, Endpoint, Attributes) => (await t(sns.SubscribeCommand, {
  TopicArn, Protocol: "sqs", Endpoint, Attributes, ReturnSubscriptionArn: true,
})).SubscriptionArn;
const rawSub = await subscribe(topic, rawArn,
  { RawMessageDelivery: "true", FilterPolicy: JSON.stringify({ color: ["blue"] }) });
const envSub = await subscribe(topic, envArn);
await subscribe(fifo, fifoArn, { RawMessageDelivery: "true" });
const { Subscriptions: subs } = await t(sns.ListSubscriptionsByTopicCommand, { TopicArn: topic });
assert.deepEqual(subs.map((s) => s.SubscriptionArn).sort(), [rawSub, envSub].sort());
const { Attributes: subAttrs } = await t(sns.GetSubscriptionAttributesCommand,
  { SubscriptionArn: rawSub });
assert.equal(subAttrs.RawMessageDelivery, "true");

const publish = async (TopicArn, Message, more = {}) =>
  (await t(sns.PublishCommand, { TopicArn, Message, ...more })).MessageId;
const ids = {
  one: await publish(topic, "one", { MessageAttributes: blue }),
  two: await publish(topic, "two", { MessageAttributes: { color: attr("red") } }),
  three: await publish(topic, "three", { Subject: "greeting" }),
};
const batch = await t(sns.PublishBatchCommand, {
  TopicArn: topic,
  PublishBatchRequestEntries: [
    { Id: "four", Message: "four", MessageAttributes: blue },
    { Id: "five", Message: "five", MessageAttributes: { ...blue, count: attr("5", "Number") } },
  ],
});
assert.equal(batch.Successful.length, 2);
assert.equal(batch.Failed?.length ?? 0, 0);
for (const e of batch.Successful) ids[e.Id] = e.MessageId;

// The raw queue: only the blue ones, bodies as published, the attributes
// as SQS message attributes.
const raw = Object.fromEntries((await drain(rawUrl, 3)).map((m) => [m.Body, m]));
assert.deepEqual(Object.keys(raw).sort(), ["five", "four", "one"]);
for (const m of Object.values(raw)) assert.equal(m.MessageAttributes.color.StringValue, "blue");
assert.deepEqual(raw.five.MessageAttributes.count, { DataType: "Number", StringValue: "5" });

// The envelope queue: every message, in SNS's JSON notification.
const env = {};
for (const m of await drain(envUrl, 5)) {
  const n = JSON.parse(m.Body);
  env[n.Message] = n;
}
assert.deepEqual(Object.keys(env).sort(), Object.keys(ids).sort());
for (const [body, n] of Object.entries(env)) {
  assert.equal(n.Type, "Notification");
  assert.equal(n.TopicArn, topic);
  assert.equal(n.MessageId, ids[body]);
  for (const f of ["Timestamp", "SignatureVersion", "Signature", "SigningCertURL", "UnsubscribeURL"]) {
    assert.ok(n[f], `envelope lacks ${f}: ${JSON.stringify(n)}`);
  }
}
assert.equal(env.three.Subject, "greeting");
assert.equal(env.one.Subject, undefined);
assert.deepEqual(env.one.MessageAttributes.color, { Type: "String", Value: "blue" });

// FIFO: one group in order, the repeated body deduplicated.
for (const b of ["f-1", "f-2", "f-1", "f-3"]) await publish(fifo, b, { MessageGroupId: "g1" });
assert.deepEqual((await drain(fifoUrl, 3)).map((m) => m.Body), ["f-1", "f-2", "f-3"]);

// Unsubscribed, the raw queue hears nothing more; the envelope queue still
// does, and hearing it there means the publish was delivered.
await t(sns.UnsubscribeCommand, { SubscriptionArn: rawSub });
const six = await publish(topic, "six", { MessageAttributes: blue });
assert.deepEqual((await drain(envUrl, 1)).map((m) => JSON.parse(m.Body).MessageId), [six]);
assert.deepEqual([...await drain(rawUrl, 1, 3000), ...await drain(fifoUrl, 1, 3000)], []);

for (const TopicArn of [topic, fifo]) await t(sns.DeleteTopicCommand, { TopicArn });
const { Topics: topics } = await t(sns.ListTopicsCommand, {});
assert.ok(!topics.some((x) => x.TopicArn === topic || x.TopicArn === fifo), "topics still listed");
for (const QueueUrl of [rawUrl, envUrl, fifoUrl]) await q(sqs.DeleteQueueCommand, { QueueUrl });
console.log("js suite passed");

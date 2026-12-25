// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

package kythira.suite;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import software.amazon.awssdk.http.urlconnection.UrlConnectionHttpClient;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.sns.SnsClient;
import software.amazon.awssdk.services.sns.model.MessageAttributeValue;
import software.amazon.awssdk.services.sns.model.PublishBatchRequestEntry;
import software.amazon.awssdk.services.sns.model.PublishBatchResponse;
import software.amazon.awssdk.services.sns.model.PublishRequest;
import software.amazon.awssdk.services.sns.model.Subscription;
import software.amazon.awssdk.services.sns.model.Topic;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.Message;
import software.amazon.awssdk.services.sqs.model.QueueAttributeName;

/**
 * The fan-out scenario (../README.md) through aws-sdk-java-v2: SNS topics delivering to SQS
 * queues, checked on the queues. Usage: sns-suite-java SNS_ENDPOINT SQS_ENDPOINT
 */
public final class SnsSuite {
    private static final String PREFIX = "suite-java";
    private static final long WAIT_MS = 30_000;
    private static final ObjectMapper JSON = new ObjectMapper();

    private static SnsClient sns;
    private static SqsClient sqs;

    private SnsSuite() {}

    private static void check(boolean ok, String what) {
        if (!ok) {
            System.err.println("java suite: " + what);
            System.exit(1);
        }
    }

    private static String[] queue(String name, Map<QueueAttributeName, String> attrs) {
        String url = sqs.createQueue(b -> b.queueName(name).attributes(attrs)).queueUrl();
        String arn = sqs.getQueueAttributes(b -> b.queueUrl(url)
                .attributeNames(QueueAttributeName.QUEUE_ARN)).attributes()
                .get(QueueAttributeName.QUEUE_ARN);
        return new String[] {url, arn};
    }

    /** The queue policy real SQS needs before SNS may send to it. */
    private static void allow(String[] q, String topic) throws Exception {
        String policy = JSON.writeValueAsString(Map.of(
                "Version", "2012-10-17",
                "Statement", List.of(Map.of(
                        "Effect", "Allow",
                        "Principal", Map.of("Service", "sns.amazonaws.com"),
                        "Action", "sqs:SendMessage",
                        "Resource", q[1],
                        "Condition", Map.of("ArnEquals", Map.of("aws:SourceArn", topic))))));
        sqs.setQueueAttributes(b -> b.queueUrl(q[0])
                .attributes(Map.of(QueueAttributeName.POLICY, policy)));
    }

    /** Receives until {@code want} messages arrived (deleting each) or {@code waitMs} passed. */
    private static List<Message> drain(String url, int want, long waitMs) {
        List<Message> got = new ArrayList<>();
        long end = System.currentTimeMillis() + waitMs;
        while (got.size() < want && System.currentTimeMillis() < end) {
            for (Message m : sqs.receiveMessage(b -> b.queueUrl(url).maxNumberOfMessages(10)
                    .waitTimeSeconds(1).messageAttributeNames("All")).messages()) {
                got.add(m);
                sqs.deleteMessage(b -> b.queueUrl(url).receiptHandle(m.receiptHandle()));
            }
        }
        return got;
    }

    private static MessageAttributeValue attr(String type, String value) {
        return MessageAttributeValue.builder().dataType(type).stringValue(value).build();
    }

    private static String subscribe(String topic, String arn, Map<String, String> attrs) {
        return sns.subscribe(b -> b.topicArn(topic).protocol("sqs").endpoint(arn)
                .attributes(attrs).returnSubscriptionArn(true)).subscriptionArn();
    }

    private static String publish(String topic, String body, PublishRequest.Builder more) {
        return sns.publish(more.topicArn(topic).message(body).build()).messageId();
    }

    public static void main(String[] args) throws Exception {
        sns = SnsClient.builder().endpointOverride(URI.create(args[0])).region(Region.US_EAST_1)
                .httpClientBuilder(UrlConnectionHttpClient.builder()).build();
        sqs = SqsClient.builder().endpointOverride(URI.create(args[1])).region(Region.US_EAST_1)
                .httpClientBuilder(UrlConnectionHttpClient.builder()).build();

        String[] raw = queue(PREFIX + "-raw", Map.of());
        String[] env = queue(PREFIX + "-env", Map.of());
        String[] fifoQ = queue(PREFIX + ".fifo", Map.of(QueueAttributeName.FIFO_QUEUE, "true",
                QueueAttributeName.CONTENT_BASED_DEDUPLICATION, "true"));

        String topic = sns.createTopic(b -> b.name(PREFIX)).topicArn();
        String fifo = sns.createTopic(b -> b.name(PREFIX + ".fifo").attributes(Map.of(
                "FifoTopic", "true", "ContentBasedDeduplication", "true"))).topicArn();
        allow(raw, topic);
        allow(env, topic);
        allow(fifoQ, fifo);

        String rawSub = subscribe(topic, raw[1], Map.of("RawMessageDelivery", "true",
                "FilterPolicy", "{\"color\":[\"blue\"]}"));
        String envSub = subscribe(topic, env[1], Map.of());
        subscribe(fifo, fifoQ[1], Map.of("RawMessageDelivery", "true"));
        Set<String> subs = new TreeSet<>();
        for (Subscription s : sns.listSubscriptionsByTopic(b -> b.topicArn(topic)).subscriptions()) {
            subs.add(s.subscriptionArn());
        }
        check(subs.equals(new TreeSet<>(Set.of(rawSub, envSub))), "subscriptions " + subs);
        check("true".equals(sns.getSubscriptionAttributes(b -> b.subscriptionArn(rawSub))
                .attributes().get("RawMessageDelivery")), "raw delivery attribute");

        Map<String, MessageAttributeValue> blue = Map.of("color", attr("String", "blue"));
        Map<String, String> ids = new HashMap<>();
        ids.put("one", publish(topic, "one", PublishRequest.builder().messageAttributes(blue)));
        ids.put("two", publish(topic, "two", PublishRequest.builder()
                .messageAttributes(Map.of("color", attr("String", "red")))));
        ids.put("three", publish(topic, "three", PublishRequest.builder().subject("greeting")));
        PublishBatchResponse batch = sns.publishBatch(b -> b.topicArn(topic).publishBatchRequestEntries(
                PublishBatchRequestEntry.builder().id("four").message("four")
                        .messageAttributes(blue).build(),
                PublishBatchRequestEntry.builder().id("five").message("five")
                        .messageAttributes(Map.of("color", attr("String", "blue"),
                                "count", attr("Number", "5"))).build()));
        check(batch.successful().size() == 2 && batch.failed().isEmpty(), "batch " + batch);
        batch.successful().forEach(e -> ids.put(e.id(), e.messageId()));

        // The raw queue: only the blue ones, bodies as published, the
        // attributes as SQS message attributes.
        Map<String, Message> rawGot = new HashMap<>();
        drain(raw[0], 3, WAIT_MS).forEach(m -> rawGot.put(m.body(), m));
        check(rawGot.keySet().equals(Set.of("one", "four", "five")), "raw queue got " + rawGot.keySet());
        rawGot.values().forEach(m -> check(
                "blue".equals(m.messageAttributes().get("color").stringValue()), "raw attributes " + m));
        var count = rawGot.get("five").messageAttributes().get("count");
        check("Number".equals(count.dataType()) && "5".equals(count.stringValue()), "raw number " + count);

        // The envelope queue: every message, in SNS's JSON notification.
        Map<String, JsonNode> envGot = new HashMap<>();
        for (Message m : drain(env[0], 5, WAIT_MS)) {
            JsonNode n = JSON.readTree(m.body());
            envGot.put(n.path("Message").asText(), n);
        }
        check(envGot.keySet().equals(ids.keySet()), "envelope queue got " + envGot.keySet());
        for (var e : envGot.entrySet()) {
            JsonNode n = e.getValue();
            check("Notification".equals(n.path("Type").asText())
                    && topic.equals(n.path("TopicArn").asText()), "envelope " + n);
            check(ids.get(e.getKey()).equals(n.path("MessageId").asText()), "message id " + n);
            for (String f : List.of("Timestamp", "SignatureVersion", "Signature", "SigningCertURL",
                    "UnsubscribeURL")) {
                check(!n.path(f).asText().isEmpty(), "envelope lacks " + f + ": " + n);
            }
        }
        check("greeting".equals(envGot.get("three").path("Subject").asText()), "subject");
        check(!envGot.get("one").has("Subject"), "a subject nobody set");
        JsonNode color = envGot.get("one").path("MessageAttributes").path("color");
        check("String".equals(color.path("Type").asText()) && "blue".equals(color.path("Value").asText()),
                "envelope attributes " + envGot.get("one"));

        // FIFO: one group in order, the repeated body deduplicated.
        for (String b : List.of("f-1", "f-2", "f-1", "f-3")) {
            publish(fifo, b, PublishRequest.builder().messageGroupId("g1"));
        }
        List<String> order = drain(fifoQ[0], 3, WAIT_MS).stream().map(Message::body).toList();
        check(order.equals(List.of("f-1", "f-2", "f-3")), "fifo queue got " + order);

        // Unsubscribed, the raw queue hears nothing more; the envelope
        // queue still does, and hearing it there means the publish was
        // delivered.
        sns.unsubscribe(b -> b.subscriptionArn(rawSub));
        String six = publish(topic, "six", PublishRequest.builder().messageAttributes(blue));
        List<String> heard = new ArrayList<>();
        for (Message m : drain(env[0], 1, WAIT_MS)) {
            heard.add(JSON.readTree(m.body()).path("MessageId").asText());
        }
        check(heard.equals(List.of(six)), "after unsubscribe the envelope queue got " + heard);
        List<Message> left = new ArrayList<>(drain(raw[0], 1, 3000));
        left.addAll(drain(fifoQ[0], 1, 3000));
        check(left.isEmpty(), "left over " + left);

        for (String t : List.of(topic, fifo)) {
            sns.deleteTopic(b -> b.topicArn(t));
        }
        for (Topic t : sns.listTopics().topics()) {
            check(!t.topicArn().equals(topic) && !t.topicArn().equals(fifo),
                    "topic still listed after delete: " + t.topicArn());
        }
        for (String[] q : List.of(raw, env, fifoQ)) {
            sqs.deleteQueue(b -> b.queueUrl(q[0]));
        }
        System.out.println("java suite passed");
    }
}

// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The fan-out scenario (../README.md) through aws-sdk-go-v2: SNS topics
// delivering to SQS queues, checked on the queues.
// Usage: sns-suite-go SNS_ENDPOINT SQS_ENDPOINT
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	snstypes "github.com/aws/aws-sdk-go-v2/service/sns/types"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"
)

const prefix = "suite-go"

func check(ok bool, format string, args ...any) {
	if !ok {
		fmt.Fprintf(os.Stderr, "go suite: "+format+"\n", args...)
		os.Exit(1)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		fmt.Fprintf(os.Stderr, "go suite: %v\n", err)
		os.Exit(1)
	}
	return v
}

var (
	ctx = context.Background()
	tc  *sns.Client
	qc  *sqs.Client
)

func queue(name string, attrs map[string]string) (string, string) {
	url := must(qc.CreateQueue(ctx, &sqs.CreateQueueInput{QueueName: &name, Attributes: attrs})).QueueUrl
	out := must(qc.GetQueueAttributes(ctx, &sqs.GetQueueAttributesInput{
		QueueUrl: url, AttributeNames: []sqstypes.QueueAttributeName{sqstypes.QueueAttributeNameQueueArn},
	}))
	return *url, out.Attributes["QueueArn"]
}

// allow sets the queue policy real SQS needs before SNS may send to it.
func allow(url, arn, topic string) {
	policy := must(json.Marshal(map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{map[string]any{
			"Effect": "Allow", "Principal": map[string]string{"Service": "sns.amazonaws.com"},
			"Action": "sqs:SendMessage", "Resource": arn,
			"Condition": map[string]any{"ArnEquals": map[string]string{"aws:SourceArn": topic}},
		}},
	}))
	must(qc.SetQueueAttributes(ctx, &sqs.SetQueueAttributesInput{
		QueueUrl: &url, Attributes: map[string]string{"Policy": string(policy)},
	}))
}

// drain receives until want messages arrived (deleting each) or wait passed.
func drain(url string, want int, wait time.Duration) []sqstypes.Message {
	var got []sqstypes.Message
	end := time.Now().Add(wait)
	for len(got) < want && time.Now().Before(end) {
		out := must(qc.ReceiveMessage(ctx, &sqs.ReceiveMessageInput{
			QueueUrl: &url, MaxNumberOfMessages: 10, WaitTimeSeconds: 1,
			MessageAttributeNames: []string{"All"},
		}))
		for _, m := range out.Messages {
			got = append(got, m)
			must(qc.DeleteMessage(ctx, &sqs.DeleteMessageInput{QueueUrl: &url, ReceiptHandle: m.ReceiptHandle}))
		}
	}
	return got
}

func attr(kind, value string) snstypes.MessageAttributeValue {
	return snstypes.MessageAttributeValue{DataType: aws.String(kind), StringValue: aws.String(value)}
}

type notification struct {
	Type, MessageId, TopicArn, Message, Timestamp               string
	Subject                                                     *string
	SignatureVersion, Signature, SigningCertURL, UnsubscribeURL string
	MessageAttributes                                           map[string]map[string]string
}

func main() {
	cfg := must(config.LoadDefaultConfig(ctx, config.WithRegion("us-east-1")))
	tc = sns.NewFromConfig(cfg, func(o *sns.Options) { o.BaseEndpoint = aws.String(os.Args[1]) })
	qc = sqs.NewFromConfig(cfg, func(o *sqs.Options) { o.BaseEndpoint = aws.String(os.Args[2]) })
	const wait = 30 * time.Second

	rawURL, rawARN := queue(prefix+"-raw", nil)
	envURL, envARN := queue(prefix+"-env", nil)
	fifoURL, fifoARN := queue(prefix+".fifo", map[string]string{"FifoQueue": "true", "ContentBasedDeduplication": "true"})

	topic := *must(tc.CreateTopic(ctx, &sns.CreateTopicInput{Name: aws.String(prefix)})).TopicArn
	fifo := *must(tc.CreateTopic(ctx, &sns.CreateTopicInput{
		Name:       aws.String(prefix + ".fifo"),
		Attributes: map[string]string{"FifoTopic": "true", "ContentBasedDeduplication": "true"},
	})).TopicArn
	allow(rawURL, rawARN, topic)
	allow(envURL, envARN, topic)
	allow(fifoURL, fifoARN, fifo)

	subscribe := func(t, arn string, attrs map[string]string) string {
		return *must(tc.Subscribe(ctx, &sns.SubscribeInput{
			TopicArn: &t, Protocol: aws.String("sqs"), Endpoint: &arn, Attributes: attrs,
			ReturnSubscriptionArn: true,
		})).SubscriptionArn
	}
	rawSub := subscribe(topic, rawARN, map[string]string{"RawMessageDelivery": "true", "FilterPolicy": `{"color":["blue"]}`})
	envSub := subscribe(topic, envARN, nil)
	subscribe(fifo, fifoARN, map[string]string{"RawMessageDelivery": "true"})
	var subs []string
	for _, s := range must(tc.ListSubscriptionsByTopic(ctx, &sns.ListSubscriptionsByTopicInput{TopicArn: &topic})).Subscriptions {
		subs = append(subs, *s.SubscriptionArn)
	}
	slices.Sort(subs)
	want := []string{rawSub, envSub}
	slices.Sort(want)
	check(slices.Equal(subs, want), "subscriptions %v", subs)
	got := must(tc.GetSubscriptionAttributes(ctx, &sns.GetSubscriptionAttributesInput{SubscriptionArn: &rawSub}))
	check(got.Attributes["RawMessageDelivery"] == "true", "raw delivery attribute %v", got.Attributes)

	blue := map[string]snstypes.MessageAttributeValue{"color": attr("String", "blue")}
	publish := func(t, body string, in sns.PublishInput) string {
		in.TopicArn, in.Message = &t, &body
		return *must(tc.Publish(ctx, &in)).MessageId
	}
	ids := map[string]string{
		"one": publish(topic, "one", sns.PublishInput{MessageAttributes: blue}),
		"two": publish(topic, "two", sns.PublishInput{MessageAttributes: map[string]snstypes.MessageAttributeValue{
			"color": attr("String", "red")}}),
		"three": publish(topic, "three", sns.PublishInput{Subject: aws.String("greeting")}),
	}
	batch := must(tc.PublishBatch(ctx, &sns.PublishBatchInput{TopicArn: &topic, PublishBatchRequestEntries: []snstypes.PublishBatchRequestEntry{
		{Id: aws.String("four"), Message: aws.String("four"), MessageAttributes: blue},
		{Id: aws.String("five"), Message: aws.String("five"), MessageAttributes: map[string]snstypes.MessageAttributeValue{
			"color": attr("String", "blue"), "count": attr("Number", "5")}},
	}}))
	check(len(batch.Successful) == 2 && len(batch.Failed) == 0, "batch %+v", batch)
	for _, e := range batch.Successful {
		ids[*e.Id] = *e.MessageId
	}

	// The raw queue: only the blue ones, bodies as published, the
	// attributes as SQS message attributes.
	raw := map[string]sqstypes.Message{}
	for _, m := range drain(rawURL, 3, wait) {
		raw[*m.Body] = m
	}
	check(slices.Equal(slices.Sorted(maps.Keys(raw)), []string{"five", "four", "one"}), "raw queue got %v", slices.Sorted(maps.Keys(raw)))
	for b, m := range raw {
		check(*m.MessageAttributes["color"].StringValue == "blue", "raw attributes of %s", b)
	}
	count := raw["five"].MessageAttributes["count"]
	check(*count.DataType == "Number" && *count.StringValue == "5", "raw number %+v", count)

	// The envelope queue: every message, in SNS's JSON notification.
	env := map[string]notification{}
	for _, m := range drain(envURL, 5, wait) {
		var n notification
		must(0, json.Unmarshal([]byte(*m.Body), &n))
		env[n.Message] = n
	}
	check(slices.Equal(slices.Sorted(maps.Keys(env)), slices.Sorted(maps.Keys(ids))), "envelope queue got %v", slices.Sorted(maps.Keys(env)))
	for body, n := range env {
		check(n.Type == "Notification" && n.TopicArn == topic, "envelope %+v", n)
		check(n.MessageId == ids[body], "message id %s != %s", n.MessageId, ids[body])
		check(n.Timestamp != "" && n.SignatureVersion != "" && n.Signature != "" &&
			n.SigningCertURL != "" && n.UnsubscribeURL != "", "envelope fields %+v", n)
	}
	check(env["three"].Subject != nil && *env["three"].Subject == "greeting", "subject %+v", env["three"])
	check(env["one"].Subject == nil, "a subject nobody set")
	c := env["one"].MessageAttributes["color"]
	check(c["Type"] == "String" && c["Value"] == "blue", "envelope attributes %v", env["one"].MessageAttributes)

	// FIFO: one group in order, the repeated body deduplicated.
	for _, b := range []string{"f-1", "f-2", "f-1", "f-3"} {
		publish(fifo, b, sns.PublishInput{MessageGroupId: aws.String("g1")})
	}
	var order []string
	for _, m := range drain(fifoURL, 3, wait) {
		order = append(order, *m.Body)
	}
	check(slices.Equal(order, []string{"f-1", "f-2", "f-3"}), "fifo queue got %v", order)

	// Unsubscribed, the raw queue hears nothing more; the envelope queue
	// still does, and hearing it there means the publish was delivered.
	must(tc.Unsubscribe(ctx, &sns.UnsubscribeInput{SubscriptionArn: &rawSub}))
	six := publish(topic, "six", sns.PublishInput{MessageAttributes: blue})
	var heard []string
	for _, m := range drain(envURL, 1, wait) {
		var n notification
		must(0, json.Unmarshal([]byte(*m.Body), &n))
		heard = append(heard, n.MessageId)
	}
	check(slices.Equal(heard, []string{six}), "after unsubscribe the envelope queue got %v", heard)
	left := append(drain(rawURL, 1, 3*time.Second), drain(fifoURL, 1, 3*time.Second)...)
	check(len(left) == 0, "left over %d", len(left))

	for _, t := range []string{topic, fifo} {
		must(tc.DeleteTopic(ctx, &sns.DeleteTopicInput{TopicArn: &t}))
	}
	for _, t := range must(tc.ListTopics(ctx, &sns.ListTopicsInput{})).Topics {
		check(*t.TopicArn != topic && *t.TopicArn != fifo, "topic %s still listed after delete", *t.TopicArn)
	}
	for _, u := range []string{rawURL, envURL, fifoURL} {
		must(qc.DeleteQueue(ctx, &sqs.DeleteQueueInput{QueueUrl: &u}))
	}
	fmt.Println("go suite passed")
}

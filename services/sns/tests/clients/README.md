# SNS client suites

`.kiro/specs/sns-compatible-notifications/` task 11, Requirement 12.2: the
AWS CLI v2, boto3, aws-sdk-go-v2, aws-sdk-js-v3 and aws-sdk-java-v2 run one
fan-out scenario against Kythira SNS, which delivers to queues on a Kythira
SQS node. Every check is made on what the queues receive, so a client passes
only if the message went through publish, the topic's log, the delivery
layer and SQS.

`run_suite.sh` starts the SQS node and the SNS layout, runs the clients and
stops everything. `SNS_SUITE_LAYOUT` picks the layout:

| Layout | Nodes |
|---|---|
| `single` (default) | one in-memory node with every layer |
| `split` | five durable nodes, one per layer: the gateway the clients talk to, a front end, a delivery node, a data node, and a segment node holding the data node's publish log |

CI (`.github/workflows/sns-module.yml`, job `clients`) runs every client on
both layouts with the `sns_node` and `sqs_node` of the build job. To run it
locally:

```sh
SNS_NODE=build/sns_node SQS_NODE=build/sqs_node SNS_SUITE_LAYOUT=split \
  services/sns/tests/clients/run_suite.sh boto3 go
```

## Pins

| Client | Version | Pinned by |
|---|---|---|
| AWS CLI v2 | 2.31.0 | the CI step's download URL |
| boto3 | 1.43.126 (botocore 1.43.126) | `../evidence/requirements.txt` |
| aws-sdk-go-v2 | `service/sns` 1.47.10, `service/sqs` 1.53.0, core 1.48.0 | `go/go.sum` |
| aws-sdk-js-v3 | `@aws-sdk/client-sns` and `client-sqs` 3.1166.0 | `js/package-lock.json` |
| aws-sdk-java-v2 | 2.57.11, sync clients, URL connection HTTP | `java/build.gradle` |

The SNS clients are the versions the wire evidence was recorded with
(`../evidence/README.md`).

## The scenario

Every client runs the same steps, with its own name prefix
(`suite-<client>`), so the suites can share one node:

1. Create three queues: `-raw` and `-env` (standard), and `.fifo` (FIFO,
   content-based deduplication). Read each queue's ARN.
2. Create a standard topic and a FIFO topic (content-based deduplication),
   and give each queue the policy real SQS needs before SNS may send to it.
3. Subscribe `-raw` to the standard topic with `RawMessageDelivery` and the
   filter policy `{"color":["blue"]}`, `-env` with neither, and `.fifo` to
   the FIFO topic with `RawMessageDelivery`, each with
   `ReturnSubscriptionArn`. `ListSubscriptionsByTopic` must list the two
   standard ones, and `GetSubscriptionAttributes` must show raw delivery.
4. Publish `one` (color blue), `two` (color red) and `three` (subject
   `greeting`, no attributes), then `PublishBatch` `four` (blue) and `five`
   (blue, and a `Number` attribute `count` = 5).
5. `-raw` must receive exactly `one`, `four` and `five`, as published, with
   the attributes as SQS message attributes (`count` keeps its `Number`
   type).
6. `-env` must receive all five, each an SNS JSON notification: `Type`
   `Notification`, the topic's ARN, the `MessageId` the publish returned,
   `Timestamp`, `SignatureVersion`, `Signature`, `SigningCertURL` and
   `UnsubscribeURL`; `three` carries its subject, `one` no subject and its
   attribute as `{"Type":"String","Value":"blue"}`.
7. Publish `f-1`, `f-2`, `f-1`, `f-3` to the FIFO topic in one group:
   `.fifo` must receive `f-1`, `f-2`, `f-3` in that order, the repeat
   deduplicated.
8. Unsubscribe `-raw` and publish `six` (blue). `-env` must receive it,
   which shows the publish was delivered, and then `-raw` and `.fifo` must
   stay empty for three seconds.
9. Delete the topics (`ListTopics` must no longer list them) and the
   queues.

Each receive waits up to 30 seconds for what it expects and deletes every
message it takes.

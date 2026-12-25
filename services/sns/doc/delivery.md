# Delivery semantics

`.kiro/specs/sns-compatible-notifications/` Requirements 5, 6 and 13.1:
what a publisher and a subscriber can count on. The code is
`../include/kythira/sns/sns_delivery.hpp` (workers),
`sns_delivery_policy.hpp` (retries), `sns_targets.hpp` and
`sns_transports.hpp` (the protocols) and `sns_delivery_format.hpp` (the
bytes on the wire).

## Publishing

- `Publish` and `PublishBatch` (up to ten entries) answer a message id once
  the message has committed to the topic's publish log through Raft. An
  acknowledged message survives the loss of any minority of data nodes.
- A publish never waits for delivery, as on SNS.
- A publish that cannot commit in time (`SNS_PROPOSE_TIMEOUT_MS`, 5 s)
  answers SNS's retryable `InternalError`. It may still commit, so a
  standard topic can then hold the message twice; a FIFO topic's
  deduplication makes the SDK's retry safe.
- FIFO topics deduplicate by `MessageDeduplicationId`, or by the body's
  SHA-256 with `ContentBasedDeduplication`, for five minutes. The records
  are in the topic state, so they hold across leader changes and restarts.
  A duplicate is answered the first publish's message id and sequence
  number and delivered once.
- FIFO topics deliver only to FIFO SQS queues; Subscribe refuses anything
  else, as SNS does.

## At least once

Every message is delivered at least once to every subscription whose
filter policy matches, as SNS promises. A worker moves a subscription's
cursor past a message only when the message was taken or is in retry
state, and commits both together under its lease. So a message is
delivered again when:

- a worker stops (or is killed) after sending and before committing; its
  successor starts from the last committed cursor;
- a worker's commit does not land (a lost leader, a partition), and the
  same or another worker sends the batch again;
- a subscriber took the message but answered late or not at all: an HTTP
  endpoint that answers after the 15-second timeout, an SQS `SendMessage`
  whose answer was lost.

A duplicate repeats the same `MessageId`, so subscribers deduplicate on
it. In normal running, and after a single node failure, the container
scenario counts only a pass or two delivered again, never the log
(`../tests/docker/`).

## Order

- **Standard topics** promise no order, as on SNS. In practice one worker
  delivers a topic in log order, but retries and failovers reorder.
- **FIFO topics** deliver each message group in order to each
  subscription, with one message of a group in flight per subscription. A
  message whose group has an earlier message waiting for a retry waits
  behind it, so a slow or failing subscription holds back its own groups
  only, and other subscriptions and groups keep moving.

## Which subscriptions get a message

- A subscription that waits for confirmation (HTTP, HTTPS and email; SQS in
  the same account is confirmed at once) gets nothing until it is
  confirmed, then what is published after.
- A `FilterPolicy` is evaluated by the worker, on the message attributes
  (`FilterPolicyScope` `MessageAttributes`, the default) or on the body as
  JSON (`MessageBody`), with SNS's operators: exact, `prefix`, `suffix`,
  `equals-ignore-case`, `wildcard`, `anything-but`, `numeric`, `exists`,
  `cidr` and `$or`. A message the policy does not match is skipped, not
  counted as a failure. Subscribe checks the grammar and SNS's limits.
- `throttlePolicy.maxReceivesPerSecond` limits deliveries to a
  subscription; the excess waits and its cursor does not move.

## What a subscriber gets

- Without `RawMessageDelivery`, SNS's JSON document (`Notification`, or
  `SubscriptionConfirmation` with the token), byte for byte as recorded
  from real SNS (`../tests/evidence/deliveries/`), signed with signature
  version 1 or 2 by the topic's `SignatureVersion`
  ([signatures.md](signatures.md)).
- With `RawMessageDelivery` (SQS, HTTP and HTTPS), the message body alone;
  an SQS target also gets the message attributes as SQS message
  attributes.
- With `MessageStructure=json`, each protocol's own body, else `default`.
- HTTP and HTTPS deliveries are one POST each with SNS's headers
  (`x-amz-sns-message-type`, `-message-id`, `-topic-arn`,
  `-subscription-arn`, `User-Agent`, `Accept-Encoding: gzip,deflate`),
  and HTTPS certificates must chain to `SNS_HTTP_CA` (or the system store)
  and name the host.
- SQS deliveries are one `SendMessage` each, to Kythira SQS or, for the
  accounts in `SNS_AWS_SQS_ACCOUNTS`, to real Amazon SQS
  ([configuration.md](configuration.md#delivery-targets)). A FIFO queue
  gets the message's group id and the deduplication id it was published
  with (or its content hash), so the queue's own deduplication drops a
  delivery repeated within five minutes.
- Email and email-json go through `SNS_SMTP_RELAY`; with none set, email
  subscriptions are refused at delivery and go to their dead-letter queue.

## Retries

A delivery that fails is kept as retry state (the attempts made and when
the next is due) in the topic state, so the schedule survives the worker:
a new owner resumes it where it stood.

| Protocol | Policy | In all |
|---|---|---|
| `http`, `https` | the subscription's `DeliveryPolicy` `healthyRetryPolicy`, else the topic's `http.defaultHealthyRetryPolicy` (unless the topic sets `disableSubscriptionOverrides`), else SNS's default: 3 retries 20 s apart | 4 attempts over a minute by default; a policy allows up to 100 retries, at most 3600 s apart |
| `sqs` (and the managed protocols) | fixed, SNS's: 3 immediate, 2 at 1 s, 10 backing off to 20 s, then 100,000 at 20 s | about 23 days |
| `email`, `email-json` | fixed, SNS's: 10 at 10 s, 38 backing off to 600 s, then 2 at 600 s | several hours |

The four phases (immediate, pre-backoff, backoff, post-backoff) and the
`linear`, `arithmetic`, `geometric` and `exponential` curves follow SNS's
documentation; SNS publishes the curves' shapes but not their formulas, so
the delays between the end points are approximations.

What counts as a failure:

- **HTTP**: a connection failure, a timeout, 429 or any 5xx is retried.
  Any other status outside 2xx (3xx, 4xx) is refused: no more retries.
- **SQS**: a queue that does not exist, access denied, a KMS key that
  cannot be used and an invalid message are refused; any other error is
  retried.
- **SMTP**: a 5xx reply to the recipient or the message is refused; the
  rest is retried.

## Dead-letter queues

A message whose retries are spent, or that its target refused, goes to the
subscription's dead-letter queue (`RedrivePolicy` `deadLetterTargetArn`, an
SQS queue) with the body that failed and `ErrorCode` and `ErrorMessage`
attributes, as SNS sends it. Without a dead-letter queue the message is
dropped and counted in the worker's metrics. A dead-letter send that fails
is kept and tried again every 20 seconds, so a dead-letter queue that is
down delays but does not lose the message.

## Replay

A FIFO topic with an `ArchivePolicy` keeps its log for the retention
(up to 365 days), tiered to object storage if configured. A subscription
given a `ReplayPolicy` has its cursor moved back to the policy's start; the
archived messages are delivered again, in order per group, with the
replay's status in the subscription's `ReplayStatus` attribute, and new
messages for that subscription wait until the replay has caught up.

## Encrypted topics

A topic with `KmsMasterKeyId` delivers the same bytes: the worker opens
each message before filtering and sending
([encryption.md](encryption.md)). A message whose key cannot be had now (a
KMS outage, throttling) stops its partition's pass there and is tried
again on the next one, so encrypted topics pause rather than skip.

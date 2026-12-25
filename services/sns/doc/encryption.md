# Encryption

`.kiro/specs/sns-compatible-notifications/` Requirements 9 and 13.1. The
code and the sealed format are in `../include/kythira/sns/sns_sse.hpp`;
the providers in `sns_kms.hpp`; the settings in
[configuration.md](configuration.md#encryption-at-rest-sse).

## What is encrypted, and where

A topic with `KmsMasterKeyId` has each message sealed by the front end that
takes the publish, before the entry is proposed. The Raft log, the publish
log's segments (local, in a segment node's volume, or tiered to object
storage), snapshots and every data and segment node therefore hold only
ciphertext, and the data layer never holds a key or calls a KMS. Delivery
workers open each message before they evaluate filter policies and send
it, so subscribers get the same bytes as from a topic without SSE.

Topic names, attributes, subscriptions, filter policies, tags and message
ids are not encrypted, as on SNS. Neither is the FIFO deduplication
record (the id, or the body's SHA-256 for content-based deduplication).

Messages in transit are protected by TLS: on the client listener
(`SNS_TLS_*`), between layers (the node certificates and
`SNS_PEER_CA`), to HTTPS subscribers and to SQS. A plaintext cluster
(`SNS_ALLOW_PLAINTEXT`, `KYTHIRA_NODE_INSECURE_PLAINTEXT`) is for
development only.

## Envelope keys

As on SNS, a front end asks the provider for a 256-bit data key per topic
and key id and reuses it for five minutes, then asks again. Every sealed
message carries its data key wrapped by the provider, with SNS's
encryption context (`aws:sns:topicArn` = the topic's ARN), which a KMS
key policy can condition on. So:

- any delivery node opens any message, with no state shared with the
  front end that sealed it;
- changing a topic's `KmsMasterKeyId`, or removing it, leaves the messages
  already in the log readable, and one log may hold sealed and plain
  messages side by side;
- a delivery node keeps unwrapped data keys for the same five minutes, so
  a busy topic costs one provider call per period on each front end and
  each delivery node, not one per message.

Bodies are sealed with AES-256-GCM. The additional data binds the format,
the key id, the topic ARN and the message id, so a sealed payload copied
onto another message or topic does not open.

## Key providers

`SNS_KMS` picks one provider for the node, the same on every front end and
delivery node. Data and segment nodes need none.

| `SNS_KMS` | Keys from | Use it for |
|---|---|---|
| `off` (default) | none: a publish to an SSE topic answers `KMSNotFound` | clusters without encrypted topics |
| `local` | a key derived from `SNS_KMS_PASSPHRASE_FILE`, the same file on every front end and delivery node; any key id is accepted and bound into the wrapping | development, single-site clusters |
| `aws` | AWS KMS, with this node's `SNS_KMS_*` credentials | clusters whose keys live in AWS |
| `kythira` | a Kythira KMS at `SNS_KMS_ENDPOINT`, as its trusted service | clusters beside a Kythira KMS |

The KMS credentials are separate from the delivery credentials
(`SNS_AWS_*`), so a front end that seals holds no delivery credentials,
and a delivery node's KMS permission can be limited to `Decrypt`.

Provider failures at publish are answered as SNS's errors of the same
meaning (`KMSAccessDenied`, `KMSDisabled`, `KMSInvalidState`,
`KMSNotFound`, `KMSOptInRequired`, `KMSThrottling`). At delivery, a key
that cannot be had now (an outage, throttling) stops the topic's pass at
that message, which is tried again on the next pass, so a KMS outage
delays delivery and loses nothing. A message that will never open
(tampered, another topic's) is dropped and counted. A delivery node with
no provider keeps sealed messages back until a node that has one takes
the partition.

## Encrypted SQS queues

Delivery to an encrypted SQS queue (Requirement 9.2) needs nothing here.
Kythira SQS seals what it receives under the queue's own key. Real SQS
does the same with the delivery node's credentials, whose KMS permissions
stand in for the key policy statement that admits `sns.amazonaws.com` on
AWS: give the delivery role `kms:GenerateDataKey` and `kms:Decrypt` on
the queue's key.

## Rotating keys

- **The KMS key** rotates in the KMS. Messages carry their wrapped data
  key, so the KMS's own rotation (which keeps old key material for
  decryption) is invisible here.
- **Changing `SNS_KMS_PASSPHRASE_FILE`** makes every message sealed under
  the old passphrase unopenable: a delivery node drops them. Let the
  encrypted topics' subscriptions catch up before changing it, and change
  it on every front end and delivery node together.
- **Data keys** rotate on their own every five minutes.
- **Signing keys** are a separate matter ([signatures.md](signatures.md)).

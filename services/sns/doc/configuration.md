# Configuring sns_node

`.kiro/specs/sns-compatible-notifications/` task 9. `sns_node` reads every
setting from its environment and checks all of them before it binds a port;
a refusal names the variable. The authoritative table is the header of
`../include/kythira/sns/sns_node_options.hpp`; this page explains how the
settings fit together.

## Two modes

Without `KYTHIRA_NODE_DATA_DIR`, one node runs with every layer in the
process (`sns_local_node.hpp`): the front end and handlers on core's Beast
server, the topic state machine with its publish log in a scratch directory
under `$TMPDIR`, and one delivery thread. Topics and subscriptions are kept
in memory and are lost when it stops, so this mode is for development and
client suites.

```
SNS_ALLOW_PLAINTEXT=on SNS_LISTEN=127.0.0.1:9911 \
SNS_STATIC_KEYS_FILE=keys.txt ./sns_node
aws --endpoint-url http://127.0.0.1:9911 sns create-topic --name orders
```

With `KYTHIRA_NODE_DATA_DIR` set (builds with the durable module), the node
runs the SNS service module (`cmd/sns_node/sns_module.hpp`, module number
10) alone, as `kythira_node` runs it with `KYTHIRA_SERVICES=sns`. The topic
state machine is one Raft group on `multi_raft` over the node's Raft
transport, its publish log is a record segment store in the data directory,
and a publish is answered once its entry has committed. The split layers
(`KYTHIRA_SNS_ROLES`) are a later part of task 9 and will take the same
variables. Every setting on this page applies in both modes.

## A durable cluster

The node's own settings are core's: `KYTHIRA_NODE_ID`,
`KYTHIRA_NODE_PEERS`, `KYTHIRA_NODE_RAFT_BIND`, `KYTHIRA_NODE_RAFT_PORT`,
`KYTHIRA_NODE_TLS_CERT`, `_TLS_KEY`, `_TLS_CA` and
`KYTHIRA_NODE_INSECURE_PLAINTEXT`. Every node of `KYTHIRA_NODE_PEERS` is a
voter of the one SNS group. The SNS listener takes the node's certificate,
key and plaintext switch when `SNS_TLS_CERT`, `SNS_TLS_KEY` and
`SNS_ALLOW_PLAINTEXT` are unset. SNS adds:

| Variable | Default | Notes |
|---|---|---|
| `SNS_FORWARD_SECRET` | none | At least 16 bytes, the same on every node. Required with more than one node. Signs the calls between nodes (below). |
| `SNS_PEER_ENDPOINTS` | every peer's host on this node's SNS port | `id=scheme://host:port` of each node's SNS listener, comma-separated. Set it when nodes listen on different ports (one host, tests); required when `SNS_LISTEN` picks its port (0). |
| `SNS_PEER_CA` | `KYTHIRA_NODE_TLS_CA` | The CA a call to another node checks it against. Required for TLS peers. |
| `SNS_PROPOSE_TIMEOUT_MS` | 5000 | How long a write waits to commit before the client gets a retryable error. |

With more than one node, `SNS_SIGNING_KEY_FILE` and `SNS_SIGNING_CERT_FILE`
are required too: a notification delivered by one node names a
`SigningCertURL` that any node must be able to serve, so every node signs
with the same key.

Any node answers any request. A node that does not lead the group sends the
command to the leader's listener at `POST /_kythira/sns/v1/propose`, which
proposes it and answers what it committed and at which index; the first
node then waits until its own replica has applied that far, so a read that
follows a write on the same node sees it. A forwarded command is never
forwarded again. A replica installing a snapshot fetches the publish log
segments it lacks from its peers at `POST /_kythira/sns/v1/segment`, and
checks each against the size and SHA-256 the snapshot names. Both endpoints
carry no SigV4: they are authenticated by `x-kythira-forward:
<unix seconds>:<HMAC-SHA256 hex>` over the timestamp and the body under
`SNS_FORWARD_SECRET`, refused more than 60 seconds off, and answer 404 on a
node without the secret. The scheme is the SQS and Kinesis modules'.

Every node runs a delivery worker over its own replica, named by its node
id. The leases in the topic state give each delivery partition one worker
at a time, and a worker proposes to take a partition only when no other
worker's lease on it is live, so an idle cluster commits nothing. A stopped
node's partitions move to another worker once its leases lapse (30
seconds), or at once on a clean stop, which releases them.

```
# node 1 of 3 (nodes 2 and 3 differ only in their id and ports)
KYTHIRA_NODE_DATA_DIR=/var/lib/kythira/sns KYTHIRA_NODE_ID=1 \
KYTHIRA_NODE_PEERS=1=sns1:7400,2=sns2:7400,3=sns3:7400 \
KYTHIRA_NODE_TLS_CERT=node.crt KYTHIRA_NODE_TLS_KEY=node.key \
KYTHIRA_NODE_TLS_CA=ca.crt \
SNS_ENDPOINT=https://sns.example.internal:9911 \
SNS_STATIC_KEYS_FILE=keys.txt SNS_FORWARD_SECRET="$(cat forward.secret)" \
SNS_SIGNING_KEY_FILE=sign.key SNS_SIGNING_CERT_FILE=sign.crt ./sns_node
```

## The listener

| Variable | Default | Notes |
|---|---|---|
| `SNS_LISTEN` | `0.0.0.0:9911` | Port 0 picks one. |
| `SNS_TLS_CERT`, `SNS_TLS_KEY` | | Required unless `SNS_ALLOW_PLAINTEXT` is set. |
| `SNS_ALLOW_PLAINTEXT` | off | HTTP instead of HTTPS. Development only. |
| `SNS_ENDPOINT` | derived from the listener | The public URL subscribers reach. `SubscribeURL`, `UnsubscribeURL` and `SigningCertURL` are minted on it, so set it behind a load balancer or when subscribers are on another host. |
| `SNS_REGION`, `SNS_PARTITION` | `us-east-1`, `aws` | What SigV4 scopes and ARNs name. |
| `SNS_MAX_BODY_BYTES` | 4194304 | The largest request body read. |
| `SNS_COMPAT` | | `kythira:compat:*` switches for the cluster, `name=value` comma-separated (`sns_compat_profile.hpp`). |

`SNS_STATIC_KEYS_FILE` is required: access keys, one per line,
`access-key-id secret account name role` (core's `static_keys_file.hpp`).

## Unsigned requests

Three kinds of request are answered without a signature, everything else
goes to SigV4:

- `GET /SimpleNotificationService-<id>.pem`: the signing certificates
  ([signatures.md](signatures.md)).
- `GET /?Action=ConfirmSubscription&TopicArn=...&Token=...`: a
  `SubscribeURL`. The token is the authorization, as on SNS. A request that
  carries an `Authorization` header or `X-Amz-*` parameters is checked by
  SigV4 instead (`sns_links.hpp`).

The `UnsubscribeURL` still needs a signed caller: honouring it unsigned
depends on the subscription's `AuthenticateOnUnsubscribe` choice, which is
not recorded yet.

## Signing

`SNS_SIGNING_KEY_FILE` and `SNS_SIGNING_CERT_FILE` hold the RSA key and
its certificate in PEM. Without them a key is generated at start, which
suits one in-memory node: its subscribers fetch the certificate from it.
Nodes of a cluster need the same key, which the durable module will seal
and share.

## Delivery targets

| Protocol | Goes to | Settings |
|---|---|---|
| `http`, `https` | the endpoint, 15 second timeout | `SNS_HTTP_CA` (system store by default) |
| `sqs`, queue of an account in `SNS_AWS_SQS_ACCOUNTS` | real Amazon SQS | `SNS_AWS_ACCESS_KEY_ID`, `SNS_AWS_SECRET_KEY_FILE`, optional `SNS_AWS_SESSION_TOKEN_FILE` |
| `sqs`, any other queue | Kythira SQS through its API | `SNS_SQS_ENDPOINT`, `SNS_SQS_ACCESS_KEY_ID`, `SNS_SQS_SECRET_KEY_FILE`, `SNS_SQS_CA` |
| `email`, `email-json` | an SMTP relay | `SNS_SMTP_RELAY`, `SNS_SMTP_TLS`, `SNS_SMTP_USERNAME`, `SNS_SMTP_PASSWORD_FILE`, `SNS_SMTP_FROM` |

A target that is not configured refuses its deliveries, which then go to
the subscription's dead-letter queue when it has one (`sns_targets.hpp`).
The Kythira SQS key needs `sqs:SendMessage` on the subscribed queues.
Secrets are read from files, never from the environment.

`SNS_DELIVERY_IDLE_MS` (200) is how long the delivery thread waits after a
pass that did nothing. A publish wakes it at once, so this bounds only how
soon retries and lease renewals are looked at.

Topics with `KmsMasterKeyId` answer `KMSNotFound` to Publish in this mode:
no key provider is configured yet.

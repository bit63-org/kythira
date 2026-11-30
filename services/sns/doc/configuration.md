# Configuring sns_node

`.kiro/specs/sns-compatible-notifications/` task 9. `sns_node` reads every
setting from its environment and checks all of them before it binds a port;
a refusal names the variable. The authoritative table is the header of
`../include/kythira/sns/sns_node_options.hpp`; this page explains how the
settings fit together.

## What it runs today

One node with every layer in the process (`sns_local_node.hpp`): the front
end and handlers on core's Beast server, the topic state machine with its
publish log in a scratch directory under `$TMPDIR`, and one delivery thread.
Topics and subscriptions are kept in memory and are lost when it stops, so
this mode is for development and client suites. The durable module on
`multi_raft` and the split layers (`KYTHIRA_SNS_ROLES`) are the later parts
of task 9 and will take the same variables.

```
SNS_ALLOW_PLAINTEXT=on SNS_LISTEN=127.0.0.1:9911 \
SNS_STATIC_KEYS_FILE=keys.txt ./sns_node
aws --endpoint-url http://127.0.0.1:9911 sns create-topic --name orders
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

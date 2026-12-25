# SNS against real AWS

`.kiro/specs/sns-compatible-notifications/` task 12 (Requirement 12.4).
Kythira's SNS is tested against the real service as far as AWS allows.
Each part below checks one thing.

| Part | What it checks | Where it runs |
|---|---|---|
| `differential` | `../differential/sns_differential.py` against real SNS, seeds 1 to 3: the recordings CI replays. | dispatch, or a workstation |
| `sqs` | A Kythira topic delivers to real SQS queues: standard and FIFO, raw and wrapped. | dispatch, or a workstation |
| `http` | A real SNS topic and a Kythira topic deliver the same messages to one HTTPS endpoint. The requests are compared field by field. | dispatch, or a workstation |
| `bridge` | A real SNS topic delivers to a Kythira queue through the SQS bridge (the SQS bundle's `sns` part). | a workstation with `cloudflared` |
| offline `http` | `http`'s comparison against real SNS's recorded deliveries (`../evidence/deliveries/`). | CI, every change (`run_offline.sh`) |
| validators | AWS's PHP validator and `sns-validator` accept Kythira's signatures. | CI, every change (`../validators/`) |

Every run of a part against AWS spends a little money on Clark's account,
so each one needs his go in his own words. Each run:
- names what it makes `kythira-sns-rc-*` (the differential uses
  `kythira-diff-*`);
- deletes all of it at the end, even after a failure;
- lists anything left behind in its `report.md`.

The cost is a few hundred SNS requests plus a few dozen deliveries, SQS
requests and Lambda invocations. That is well under one cent.

## The parts

**sqs.** An in-memory `sns_node` delivers to this account's queues with
the ambient credentials (`SNS_AWS_SQS_ACCOUNTS`, a CI role's session
token included). The part makes four real queues: standard raw, standard
wrapped, FIFO raw and FIFO wrapped. It publishes five standard messages
with String, Number and Binary attributes, and six FIFO messages in two
groups plus a deduplicated retry. Then it checks that:
- every message arrives once;
- raw bodies arrive unchanged, with their attributes as SQS attributes;
- wrapped ones arrive as notifications whose signature verifies against
  the node's certificate;
- FIFO messages arrive in order within each group.

**http.** The endpoint is a Lambda function URL that logs each request
(`../evidence/deliveries/capture_lambda.py`, the function task 1 recorded
real SNS with). A real topic subscribes `/real/wrapped` and `/real/raw`,
and a Kythira topic subscribes `/kythira/wrapped` and `/kythira/raw`.
Each topic gets the same three messages: plain, with a subject and
attributes, and `MessageStructure` json. The two senders' requests are
paired by path, type and message. Each pair is compared on:
- header names and values, without the ones the endpoint sets;
- the body's members and their order, value by value;
- by shape only: ids, timestamps, tokens, signatures, and the certificate,
  subscribe and unsubscribe URLs.

Both sides' signatures must verify. In CI, set `SNS_CAPTURE_ROLE_ARN` to
the function's standing role. Without it a temporary role is made, which
needs `iam:CreateRole`.

**offline.** `run_offline.sh` compares Kythira against
`deliveries.json`: the confirmations and the plain, attributes and json
messages on `/a/wrapped` and `/a/raw`. It then breaks one Kythira request
three ways (a header renamed, members reordered, a timestamp without
milliseconds) and fails unless each one is reported. Its first run found
that Kythira did not send SNS's `Accept-Encoding: gzip,deflate`.

## Running it

In CI: dispatch `sns-module.yml` with the repository variable
`REAL_CLOUD_TESTS_AWS_SNS_INTEROP_ENABLED=true`. It runs `differential`,
`sqs` and `http` (job `interop-on-aws`) under the `sns-interop` role
bundle (`scripts/ci-cloud-credentials/aws/README.md`) and uploads the
run's folder.

On a workstation:

```
AWS_PROFILE=<profile> SNS_NODE=.../sns_node SQS_NODE=.../sqs_node \
  SUITE_PYTHON=.../python run_real_cloud.sh [differential] [sqs] [http] [bridge]
```

`SUITE_PYTHON` needs `../evidence/requirements.txt`. `bridge` also needs
the AWS CLI and `cloudflared`.

The recordings land in `<out>/recordings/`. Review them as
`../differential/recordings/README.md` says before checking them in.

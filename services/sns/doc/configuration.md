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
state machine is `SNS_TOPIC_GROUPS` Raft groups on `multi_raft` over the node's Raft
transport, its publish log is a record segment store in the data directory,
and a publish is answered once its entry has committed. Every setting on
this page applies in both modes; the layers below need the durable one.

## A durable cluster

The node's own settings are core's: `KYTHIRA_NODE_ID`,
`KYTHIRA_NODE_PEERS`, `KYTHIRA_NODE_RAFT_BIND`, `KYTHIRA_NODE_RAFT_PORT`,
`KYTHIRA_NODE_TLS_CERT`, `_TLS_KEY`, `_TLS_CA` and
`KYTHIRA_NODE_INSECURE_PLAINTEXT`. Every node of `KYTHIRA_NODE_PEERS` is a
voter of every SNS topic group, unless `SNS_DATA_VOTERS` names fewer (see
[Moving the data role](#moving-the-data-role)). The SNS listener takes the node's certificate,
key and plaintext switch when `SNS_TLS_CERT`, `SNS_TLS_KEY` and
`SNS_ALLOW_PLAINTEXT` are unset. SNS adds:

| Variable | Default | Notes |
|---|---|---|
| `SNS_FORWARD_SECRET` | none | At least 16 bytes, the same on every node. Required with more than one node. Signs the calls between nodes (below). |
| `SNS_PEER_ENDPOINTS` | every peer's host on this node's SNS port | `id=scheme://host:port` of each node's SNS listener, comma-separated. Set it when nodes listen on different ports (one host, tests); required when `SNS_LISTEN` picks its port (0). |
| `SNS_PEER_CA` | `KYTHIRA_NODE_TLS_CA` | The CA a call to another node checks it against. Required for TLS peers. |
| `SNS_PROPOSE_TIMEOUT_MS` | 5000 | How long a write waits to commit before the client gets a retryable error. |
| `SNS_DATA_VOTERS` | every peer | The ids, comma-separated, of the data nodes that form the groups. Any other data node of `KYTHIRA_NODE_PEERS` joins only when an evacuation adds it. |
| `SNS_GROUP_REPLICAS` | `0` | How many founding voters each topic group forms with, in turn; 0 (or at least the founding voters' count) puts every group on every founding voter. A data node holding no replica of a group reaches it at the other data nodes. Read when the groups form. See [layers.md](layers.md#the-data-layer). |
| `SNS_TOPIC_GROUPS` | `1` | How many Raft groups the topics spread over, 1 to 64. Every node of the cluster takes the same count; it is fixed when the cluster forms, and a data node started with another refuses to start. See [layers.md](layers.md#the-data-layer). |

Every node signs with the same key: a notification delivered by one node
names a `SigningCertURL` that any node must be able to serve. With
`SNS_FORWARD_SECRET` the nodes share one sealed in the topic state (see
[Signing](#signing)); `SNS_SIGNING_KEY_FILE` and `SNS_SIGNING_CERT_FILE`
give every node one by hand instead.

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

With the default roles (below) every node runs a delivery worker over its
own replica, named by its node id. The leases in the topic state give each
delivery partition one worker at a time, and a worker proposes to take a
partition only when no other worker's lease on it is live, so an idle
cluster commits nothing. A stopped node's partitions move to another
worker once its leases lapse (30 seconds), or at once on a clean stop,
which releases them.

```
# node 1 of 3 (nodes 2 and 3 differ only in their id and ports)
KYTHIRA_NODE_DATA_DIR=/var/lib/kythira/sns KYTHIRA_NODE_ID=1 \
KYTHIRA_NODE_PEERS=1=sns1:7400,2=sns2:7400,3=sns3:7400 \
KYTHIRA_NODE_TLS_CERT=node.crt KYTHIRA_NODE_TLS_KEY=node.key \
KYTHIRA_NODE_TLS_CA=ca.crt \
SNS_ENDPOINT=https://sns.example.internal:9911 \
SNS_STATIC_KEYS_FILE=keys.txt SNS_FORWARD_SECRET="$(cat forward.secret)" \
SNS_SIGNING_KEY_ROTATE_DAYS=90 ./sns_node
```

## Layers

`KYTHIRA_SNS_ROLES` picks what a durable node runs, a comma-separated
subset of `gateway`, `front_end`, `data`, `segments` and `delivery`; all
five by default.

- With `data`, the node holds a replica of the topic group (it must be in
  `KYTHIRA_NODE_PEERS`) and answers the other layers' internal calls:
  commits at `/_kythira/sns/v1/propose` and the named reads of
  `sns_data_access.hpp` at `/_kythira/sns/v1/query`.
- With `segments` beside `data`, the replica keeps its publish log on its
  own disk. A data node without `segments` keeps it in a volume on a
  segment node instead: `SNS_SEGMENT_NODES` lists them
  (`id=host:port[@group]`), every voter of `KYTHIRA_NODE_PEERS` gets its
  own (so a group needs at least as many segment nodes as voters, spread
  over placement groups where it can), and the data node reads and writes
  the volume at `/_kythira/sns/v1/volume`, signed with
  `SNS_FORWARD_SECRET` over the path and body (open to `data` identities
  over TLS). At start it waits up to 30 s for its segment node, then
  replays its Raft log over the volume as it would over its own disk.
  `segments` without `data` makes a segment node, which must be listed in
  `SNS_SEGMENT_NODES` and serves only the volumes. Moving a volume or
  giving it to a replacement is task 10's.
- With `delivery`, the node runs a delivery worker: it takes delivery
  partitions under the leases in the topic state, reads the publish log,
  delivers, and commits cursors and retry state. With `data` too it does
  all of that on its own replica in-process (Requirement 10.6); without it
  every read and commit goes to the data nodes of `SNS_DATA_ENDPOINTS`, so
  any number of delivery nodes share the work and a stopped one's
  partitions move to another once its leases lapse. Delivery nodes alone
  read the delivery credentials (below), and a node without `delivery`
  that is given any of them refuses to start.
- A delivery node keeps a record in the delivery layer's member list,
  which is replicated in the topic group itself (`layer_membership_core`
  commands, kept in its snapshots). Every `SNS_MEMBERSHIP_INTERVAL_MS` it
  announces itself until its record is committed, then reports its
  backlog (the records its partitions have yet to deliver), its mean
  delivery latency since the last report (publish to delivered) and its
  CPU share. A record marked draining makes the node take no new
  partitions, give back the leases it holds, and commit `drained`, after
  which its partitions move to the other delivery nodes. A record set back
  to serving lets it take partitions again. A node that stops leaves the
  list (`sns_delivery_membership.hpp`).
- With `front_end`, the node runs the SNS API. Without `data` it holds no
  replica and its `KYTHIRA_NODE_PEERS` is not read: every commit goes to
  the data nodes of `SNS_DATA_ENDPOINTS` (the leader commits it), and every
  read goes to one of them, at no lower an index than this node has seen
  committed, so a client reads its own writes. Without `delivery` it sends
  nothing to subscribers itself: Subscribe's confirmation is handed to a
  delivery node of `SNS_DELIVERY_ENDPOINTS` at `/_kythira/sns/v1/confirm`
  (the subscription's id and the index the commit reached), in turn, a few
  rounds with backoff. The delivery node reads the subscription back at
  that index and sends the confirmation with the token the topic state
  holds, if it is still pending (`sns_confirm_handoff.hpp`).
- With `gateway`, the node takes clients' requests. With `front_end` too it
  runs them itself. Without it, the gateway checks each request's SigV4
  signature and hands the request to a front end of
  `SNS_FRONT_END_ENDPOINTS`, in turn, as an authenticated call at
  `/_kythira/sns/v1/call`: the request as it arrived (with the client's
  address and transport, for `aws:SourceIp` and `aws:SecureTransport`)
  and who signed it. The front end runs everything after authentication
  and the gateway relays its answer. A bad signature stops at the gateway.
  An unsigned GET (a `SubscribeURL`, an `UnsubscribeURL` or a
  `SigningCertURL`) goes on whole, and the front end serves it. A call that
  fails in transit is answered as SNS's retryable `InternalError` and is
  not sent to another front end, since it may have run; the client's SDK
  retries it. A gateway alone keeps no topic state, delivers nothing, and
  has no signing key of its own.
- Without `gateway`, the listener answers the internal routes only: a data
  node, a front end or a delivery node apart serves no clients. A front end
  serves gateways' calls whenever `SNS_FORWARD_SECRET` is set.

A node started without `data` refuses to run while a replica is left in its data directory, since
that replica would still count toward the group's quorum.

| Variable | Default | Notes |
|---|---|---|
| `KYTHIRA_SNS_ROLES` | `gateway,front_end,data,segments,delivery` | The layers above. |
| `SNS_SEGMENT_NODES` | | `id=host:port[@group]`, comma-separated: the segment nodes. Required by a data node without `segments` and by a segment node apart. |
| `SNS_DATA_ENDPOINTS` | | `scheme://host:port` of each data node's SNS listener, comma-separated. Required by a front end or delivery node without `data`. |
| `SNS_FRONT_END_ENDPOINTS` | | `scheme://host:port` of each front end's SNS listener, comma-separated. Required by a gateway without `front_end`. |
| `SNS_DELIVERY_ENDPOINTS` | | `scheme://host:port` of each delivery node's SNS listener, comma-separated. Required by a front end without `delivery`. |
| `SNS_MEMBERSHIP_INTERVAL_MS` | `5000` | How often a delivery node reports to the member list (100 to 600000). |
| `SNS_PLACEMENT_GROUP` | | The placement group a delivery node's member record carries. |
| `SNS_IDENTITY_CLUSTER` | `default` | The cluster part of the layer identities accepted over TLS. |

Over TLS with a peer CA, internal callers are held to their layer
identities (`raft/layer_identity.hpp`, `kythira://sns/<cluster>/<node>?roles=...`
in the certificate): commits and reads are open to `front_end`, `data` and
`delivery`, segment fetches to `data` alone, authenticated calls to
`gateway`, and confirmation hand-offs to `front_end`. A caller whose
certificate carries no identity proves `SNS_FORWARD_SECRET` instead, which
opens every internal route, over TLS as on plaintext. `SNS_FORWARD_SECRET`
is required on every node of a cluster whose layers run apart.

Every link a notification carries (`SigningCertURL`, `UnsubscribeURL`) and
every `SubscribeURL` is built from `SNS_ENDPOINT`, and a data node apart
serves no clients, so in a split cluster set `SNS_ENDPOINT` on every node
to the address clients reach the gateways at. Delivery nodes sign with
the key whose certificate front ends serve; with the forward secret they
share it through the topic state, so no key file is needed.

```
# a data node (three or more, as above), and an API node
KYTHIRA_SNS_ROLES=data,segments ...
KYTHIRA_SNS_ROLES=gateway,front_end \
SNS_DATA_ENDPOINTS=https://sns1:9911,https://sns2:9911,https://sns3:9911 ...

# or every layer apart: data nodes as above, front ends, gateways and
# delivery nodes (the only ones given SNS_SQS_*, SNS_AWS_* and SNS_SMTP_*)
KYTHIRA_SNS_ROLES=data,segments ...
KYTHIRA_SNS_ROLES=front_end \
SNS_DATA_ENDPOINTS=https://sns1:9911,https://sns2:9911,https://sns3:9911 \
SNS_DELIVERY_ENDPOINTS=https://dv1:9911,https://dv2:9911 ...
KYTHIRA_SNS_ROLES=gateway \
SNS_FRONT_END_ENDPOINTS=https://fe1:9911,https://fe2:9911 ...
KYTHIRA_SNS_ROLES=delivery \
SNS_DATA_ENDPOINTS=https://sns1:9911,https://sns2:9911,https://sns3:9911 \
SNS_SMTP_RELAY=mail.internal:587 ...

# data nodes whose publish logs are volumes on three segment nodes
KYTHIRA_SNS_ROLES=segments \
SNS_SEGMENT_NODES=s1=seg1:9911@zone-a,s2=seg2:9911@zone-b,s3=seg3:9911@zone-c ...
KYTHIRA_SNS_ROLES=data \
SNS_SEGMENT_NODES=s1=seg1:9911@zone-a,s2=seg2:9911@zone-b,s3=seg3:9911@zone-c ...
```

### Delivery capacity

A data node with `KYTHIRA_SNS_CAPACITY=delivery` runs the delivery layer's
capacity loop while its replica leads the topic group, so only one data
node acts at a time (the lease is the group's leadership, fenced by its
term). Every `KYTHIRA_SNS_CAPACITY_INTERVAL_MS` it reads the member list,
counts each delivery node that reported within three membership intervals
(plus two seconds), and steps core's elastic capacity controller over
three signals: backlog per delivery node, mean publish-to-delivery latency
and the CPU overload mark. A signal held above its high mark for
`_SUSTAINED_MS` adds one delivery node through the Docker quorum manager;
every signal below its low mark for `_SCALE_IN_SUSTAINED_MS` marks the
least loaded node draining, the node gives its partitions back and marks
itself drained, and only then is its machine removed. The loop starts in a
dry run, which decides and logs but adds and removes nothing; set
`KYTHIRA_SNS_CAPACITY_DRY_RUN=off` once its decisions look right. A new
machine gets `KYTHIRA_NODE_ID` from the manager and everything else from
`KYTHIRA_SNS_CAPACITY_JOIN_ENV` (at least `KYTHIRA_SNS_ROLES=delivery`,
`SNS_DATA_ENDPOINTS`, `SNS_FORWARD_SECRET` and the delivery credentials'
files). The ledger is in memory: a new leader reconciles from the
containers the manager labelled. The provider's node ids are numbers
whatever `KYTHIRA_NODE_ID_KIND` the binary was built with: a new container is
`kythira-<cluster>-<n>`, labelled `kythira.cluster=<cluster>` and
`kythira.node_id=<n>`, with `KYTHIRA_NODE_ID=<n>`. Give a delivery node you start
yourself the same name, labels and id, or the loop cannot match its reports
to a container.

| Variable | Default | Notes |
|---|---|---|
| `KYTHIRA_SNS_CAPACITY` | | `delivery` runs the loop; data nodes only. |
| `KYTHIRA_SNS_CAPACITY_DRY_RUN` | `on` | Decide and log, call no provider. |
| `KYTHIRA_SNS_CAPACITY_SCALE_IN` | `on` | Allow removing delivery nodes. |
| `KYTHIRA_SNS_CAPACITY_MIN_MEMBERS`, `_MAX_MEMBERS` | `1`, `0` | Size bounds; a max of 0 is three times the first size seen. |
| `KYTHIRA_SNS_CAPACITY_BACKLOG_HIGH`, `_LOW` | `1000`, `100` | Waiting messages per delivery node; a high of 0 turns it off. |
| `KYTHIRA_SNS_CAPACITY_LATENCY_HIGH_MS`, `_LOW_MS` | `0`, `0` | Mean publish-to-delivery latency; off by default. |
| `KYTHIRA_SNS_CAPACITY_OVERLOAD_CPU` | `0.85` | CPU share that counts a node overloaded; 0 turns it off. |
| `KYTHIRA_SNS_CAPACITY_SUSTAINED_MS` | `120000` | How long a high signal must hold. |
| `KYTHIRA_SNS_CAPACITY_SCALE_IN_SUSTAINED_MS` | `900000` | How long every signal must stay low. |
| `KYTHIRA_SNS_CAPACITY_COOLDOWN_MS` | `300000` | Between two decisions. |
| `KYTHIRA_SNS_CAPACITY_DRAIN_DEADLINE_MS` | `600000` | How long a drain may take. |
| `KYTHIRA_SNS_CAPACITY_INTERVAL_MS` | `5000` | Between rounds. |
| `KYTHIRA_SNS_CAPACITY_DOCKER_URL` | `unix:///var/run/docker.sock` | The Docker daemon. |
| `KYTHIRA_SNS_CAPACITY_DOCKER_IMAGE`, `_NETWORK`, `_CLUSTER` | | Required: the image, network and cluster label of new delivery nodes. |
| `KYTHIRA_SNS_CAPACITY_NODE_PORT` | this node's | New nodes' Raft port. |
| `KYTHIRA_SNS_CAPACITY_JOIN_ENV` | | `;`-separated `KEY=VALUE` for new nodes. |

### Moving the data role

The data role is the topic group's Raft replica, and it moves between
nodes while the cluster serves: the topics, subscriptions, cursors, leases
and the publish log are replicated state, which a new replica receives
whole (its publish log segments come with the snapshot, checked as any
restore's are). A move is the membership change Raft makes safely: the
target is added as a learner, catches up and is promoted; leadership is
handed off if the evacuee leads; then the evacuee is removed. Every data
node runs the job while one is set, and only the leader acts, so a move
survives a change of leader and goes on from wherever it stood.

1. Start the target with the data role. List it in every node's
   `KYTHIRA_NODE_PEERS` and `SNS_PEER_ENDPOINTS` (and in the front ends' and
   delivery nodes' `SNS_DATA_ENDPOINTS`), and leave it out of
   `SNS_DATA_VOTERS`: it starts with no replica and waits to be added.
2. `POST /_kythira/sns/v1/membership/evacuate` on any data node with
   `{"node":"1","targets":["4"],"replicas":3}`. The node passes it on to
   the others. `POST .../membership/status` with `{}` answers a node's
   view; the leader's says `"done":true` once the evacuee holds no seat.
   `POST .../membership/cancel` drops the job everywhere.
3. `POST .../membership/release` with `{}` on the evacuee. It marks its
   replica released (`data-left` in its data directory); at its next start
   it discards the replica. Stop it, or restart it without the data role.

A released node that runs the data role again, even one named in
`SNS_DATA_VOTERS`, joins as a learner rather than forming a group from its
stale membership; the same move made the other way brings it back. A node
that still holds a replica refuses to start without the data role.

The publish log also moves on its own, without replacing the replica:
`POST .../membership/store` on the data node with
`{"to":"volume","segment_node":"s1"}` (a segment node of
`SNS_SEGMENT_NODES`; left out, placement chooses) or `{"to":"local"}`, and
an optional `"max_fence_bytes"`. It answers 202 and the move runs on the
node: sealed segments and the written part of active ones are copied while
publishing goes on, then store calls pause while the last few records are
copied (the pause, in microseconds, is in the status), and the node
switches over. `POST .../membership/store-status` answers `running`, `done`
or `refused` with the reason; a refused move leaves the old store serving.
The node records where its publish log is (`store-assignment.json` in its
data directory), so a restart reopens it there whatever its roles say, and
a volume's writer epoch rises with each move so an old writer is fenced
out.

The membership calls are internal routes: open to the data role, signed
with `SNS_FORWARD_SECRET` like the others, but over the path and the body,
so a signed call to one cannot be replayed on another.

A data node without `segments` keeps its publish log in a volume on a
segment node of `SNS_SEGMENT_NODES`, placed from the settings alone so
every node agrees: each founding voter (`SNS_DATA_VOTERS`) on a segment
node of its own, and the data nodes that join later among themselves, in
rounds of as many as there are segment nodes, in `KYTHIRA_NODE_PEERS`
order. Three nodes that take over from three founders therefore land on
three segment nodes. A segment node apart lists no peers: it holds volumes
and is in no group.

### The whole path in containers

`services/sns/tests/docker/` walks the path end to end under Docker and
rootless Podman (`docker-sns-node-tests`, and the SNS Module workflow's
container job). Three co-located nodes start; three segment nodes, three
data nodes, two front ends, two delivery nodes and two gateways join; the
data role is evacuated onto the data nodes one node at a time and each
founder is released and stopped; then three new co-located nodes take the
data role back and the split layers stop. Standard and FIFO publishers run
throughout through whichever node answers, with an SQS queue (a Kythira
`sqs_node`) and an HTTP endpoint subscribed to each topic, and one node of
every layer is killed with SIGKILL and restarted on the way. The case
passes when every acknowledged publish reached each subscriber, each FIFO
group in order, with few delivered twice. A second case stops the path
halfway and turns it round: two founders hand their seats to data nodes on
volumes, are released and restarted, and take their seats back; then a
co-located node's publish log moves in place to a volume and back, its
segment node killed while the log is there.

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

Four kinds of request are answered without a signature, everything else
goes to SigV4:

- `GET /SimpleNotificationService-<id>.pem`: the signing certificates
  ([signatures.md](signatures.md)).
- `GET /?Action=ConfirmSubscription&TopicArn=...&Token=...`: a
  `SubscribeURL`. The token is the authorization, as on SNS. A request that
  carries an `Authorization` header or `X-Amz-*` parameters is checked by
  SigV4 instead (`sns_links.hpp`). An `AuthenticateOnUnsubscribe` on the
  link is ignored: SNS honours it on signed calls only.
- `GET /?Action=Unsubscribe&SubscriptionArn=...`: the `UnsubscribeURL`
  every notification carries, for a confirmed subscription. As on SNS the
  link is the authorization, unless the subscription was confirmed by a
  signed `ConfirmSubscription` with `AuthenticateOnUnsubscribe=true`: then
  (and for a subscription not found or still pending) the request goes to
  SigV4, which refuses it unsigned.

## Signing

`SNS_SIGNING_KEY_FILE` and `SNS_SIGNING_CERT_FILE` hold the RSA key and
its certificate in PEM, the same on every front end and delivery node.

Without them, a durable node with `SNS_FORWARD_SECRET` shares one key with
the others through the topic group (`sns_signing_share.hpp`):

- The first front end or delivery node that finds no key generates one
  (RSA 2048, self-signed) and commits it. Nodes starting together commit
  one between them: the command names how many keys were ever added, so a
  second is refused and its node reads the first back.
- The key is sealed with AES-256-GCM under a key derived from the forward
  secret, so the Raft log, the snapshots and the data nodes' answers never
  hold it in the clear. A node with another secret cannot open it, and
  counts it in `signing_keys_unopened`.
- A delivery node starts delivering once it has the key. The key survives
  restarts with the topic state.
- `SNS_SIGNING_KEY_ROTATE_DAYS` (0, never, by default; at least 7) makes
  the next key once the newest is that old. Every node reads the keys
  every 10 seconds; a new key is served at once and starts signing a
  minute after it was added, so its certificate is on every front end
  before a notification names it. The key it replaces is served for the
  24-day overlap ([signatures.md](signatures.md)). The topic state keeps
  the newest five keys.

A node with neither (the in-memory mode, or a durable node alone without
the secret) generates a key at each start: its subscribers fetch the
certificate from it.

## Delivery targets

| Protocol | Goes to | Settings |
|---|---|---|
| `http`, `https` | the endpoint, 15 second timeout | `SNS_HTTP_CA` (system store by default) |
| `sqs`, queue of an account in `SNS_AWS_SQS_ACCOUNTS` | real Amazon SQS | `SNS_AWS_ACCESS_KEY_ID`, `SNS_AWS_SECRET_KEY_FILE`, optional `SNS_AWS_SESSION_TOKEN_FILE` |
| `sqs`, any other queue | Kythira SQS through its API | `SNS_SQS_ENDPOINT`, `SNS_SQS_ACCESS_KEY_ID`, `SNS_SQS_SECRET_KEY_FILE`, `SNS_SQS_CA` |
| `email`, `email-json` | an SMTP relay | `SNS_SMTP_RELAY`, `SNS_SMTP_TLS`, `SNS_SMTP_USERNAME`, `SNS_SMTP_PASSWORD_FILE`, `SNS_SMTP_FROM` |

These settings belong on delivery nodes alone (Requirement 10.5): a node
without the `delivery` role refuses any of the credentials (`SNS_SQS_*`
keys and endpoint, `SNS_AWS_*`, `SNS_SMTP_RELAY`, `SNS_SMTP_USERNAME`,
`SNS_SMTP_PASSWORD_FILE`). A target that is not configured refuses its
deliveries, which then go to
the subscription's dead-letter queue when it has one (`sns_targets.hpp`).
The Kythira SQS key needs `sqs:SendMessage` on the subscribed queues.
Secrets are read from files, never from the environment.

`SNS_DELIVERY_IDLE_MS` (200) is how long the delivery thread waits after a
pass that did nothing. On an in-memory node a publish wakes it at once, so
there it bounds only how soon retries and lease renewals are looked at. A
durable node's worker is not woken by publishes (the publish may have been
taken by another node), so there it is also how long an unloaded cluster
can take to start a delivery: half of it on average
([measurements.md](measurements.md)).

## Encryption at rest (SSE)

A topic with `KmsMasterKeyId` has each message sealed by the front end
under a data key from the provider `SNS_KMS` names, so the Raft log, the
publish log, snapshots, data nodes and segment nodes hold only ciphertext;
delivery workers open it before filtering and sending (`sns_sse.hpp`,
`sns_kms.hpp`). Set the same provider on every front end and delivery node.
Without one, Publish to such a topic answers `KMSNotFound`, and a delivery
node keeps a sealed message back until a node that can open it takes its
partition.

| Variable | Default | Notes |
|---|---|---|
| `SNS_KMS` | `off` | `local`, `aws` or `kythira`; front end and delivery nodes only. |
| `SNS_KMS_PASSPHRASE_FILE` | | `local`: a passphrase file every front end and delivery node shares. For development and single-site clusters. |
| `SNS_KMS_ENDPOINT` | AWS's | `host:port`; required for `kythira`. |
| `SNS_KMS_REGION` | `SNS_REGION` | The KMS's region. |
| `SNS_KMS_CA` | system store | The CA the KMS's certificate chains to. |
| `SNS_KMS_ACCESS_KEY_ID`, `SNS_KMS_SECRET_KEY_FILE`, `SNS_KMS_SESSION_TOKEN_FILE` | | `aws` and `kythira`: this node's KMS credentials, separate from the delivery credentials so a front end holds none of those. |

## Archives in object storage

A FIFO topic with an `ArchivePolicy` keeps its publish log for up to 365
days after every subscription has passed it, so a `ReplayPolicy` can send
it again. Those segments are read again only by a replay, so a data node
with `SNS_TIER_BUCKET` moves them to an S3-compatible object store
(`sns_tiering.hpp`, task 8). While a data node leads the topic group, its
tiering pass seals an idle archive's active segment once its newest message
is `SNS_TIER_AFTER_HOURS` old, uploads every sealed segment that old that
every subscription has passed, and commits that it is tiered; every replica
then drops its local copy. A replay reading a tiered segment fetches it back
(checked against its size and SHA-256) and stops at the next segment it
lacks until that one is fetched too, so a store that does not answer delays
a replay but never skips a message. A copy fetched back is dropped again
`SNS_TIER_KEEP_FETCHED_MS` after the last read wanted it. When the
archive's retention runs out, or the topic is deleted, the leader deletes
the objects.

An object's key is `<prefix>sns/segments/<stream hex>/<first sequence>-<SHA-256>`,
a function of the segment alone, so an upload repeated after a leader change
writes the same bytes. The requests are signed with SigV4 by the node
itself, so any S3-compatible store works: AWS S3, Kythira S3, MinIO. Give
every data node the same settings; the bucket must exist.

| Variable | Default | Notes |
|---|---|---|
| `SNS_TIER_BUCKET` | | The bucket; unset keeps archives on the nodes. Data nodes only. |
| `SNS_TIER_ENDPOINT` | AWS S3 in the region | `http(s)://host[:port]`, path-style requests. |
| `SNS_TIER_REGION` | `SNS_REGION` | The region requests are signed for. |
| `SNS_TIER_CA` | system store | The CA the store's certificate chains to. |
| `SNS_TIER_PREFIX` | | Prepended to every object key. |
| `SNS_TIER_ACCESS_KEY_ID`, `SNS_TIER_SECRET_KEY_FILE`, `SNS_TIER_SESSION_TOKEN_FILE` | | This node's credentials for the store; the key and its secret are required. |
| `SNS_TIER_AFTER_HOURS` (or `SNS_TIER_AFTER_MS`) | 24 | How old an archive segment's newest message must be to be tiered; 0 never tiers (objects of expired segments are still deleted). |
| `SNS_TIER_KEEP_FETCHED_MS` | 600000 | How long a copy a replay fetched back stays after its last read. |
| `SNS_TIER_INTERVAL_MS` | 60000 | How often the tiering pass runs. |

The metrics `tier_segments_sealed`, `tier_segments_tiered`,
`tier_objects_deleted`, `tier_copies_evicted` and `tier_failures` count the
pass's work on each data node.

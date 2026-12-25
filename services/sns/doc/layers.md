# Layers and sizing

`.kiro/specs/sns-compatible-notifications/` Requirement 13.1. How to
choose a layout for `sns_node`, what each of its five layers holds, and
what to size it by. The settings are in
[configuration.md](configuration.md#layers); moving a running cluster
between layouts is [migration.md](migration.md).

## Co-located or split

Every durable node runs all five layers unless `KYTHIRA_SNS_ROLES` says
otherwise, and that is the layout to start with:

| | Co-located (3 or 5 nodes) | Split |
|---|---|---|
| Nodes | 3 or 5, all alike | 3 or 5 data nodes (with `segments`, or on as many segment nodes), plus 2 or more each of front ends, delivery nodes and gateways |
| Hops per publish | client, node, leader (one forward when the node is a follower) | client, gateway, front end, data leader |
| Delivery reads | its own replica, in process | the data nodes, over the network |
| Scales by | bigger nodes | adding front ends, gateways or delivery nodes, each apart from the data nodes |
| Credentials | every node holds the delivery credentials | only delivery nodes hold them (Requirement 10.5) |
| Choose it when | the API and delivery traffic fit on the data nodes | delivery or API traffic outgrows the data nodes, delivery must reach networks the data nodes should not, or the delivery credentials must stay off the API nodes |

Neither layout is permanent: [migration.md](migration.md) moves a running
cluster from co-located to split and back while it serves, and the
container scenario (`../tests/docker/`) walks both directions with a node
of every layer killed on the way.

## What each layer holds

| Layer | State | Lost when a node goes | Grows with |
|---|---|---|---|
| gateway | none (the static keys file) | nothing; the client's SDK retries on another | request rate, signature checks, TLS |
| front end | none (route and key caches) | nothing | request rate, SSE sealing, authorization |
| data | a replica of the topic group: topics, subscriptions, FIFO deduplication, leases, cursors, retry state | nothing while a majority of voters remains | publish rate, subscriptions, retry state |
| segments | publish logs, local or as volumes for data nodes | nothing while the data node's other voters have theirs; its data node re-fetches | publish rate times retention |
| delivery | leases on delivery partitions, the unwrapped data key cache | nothing: its partitions move once its leases lapse (30 s), at once on a clean stop | deliveries a second, subscriber latency |

Gateways, front ends and delivery nodes are stateless: run any number,
list them in each other's endpoint settings, replace them freely.

## The data layer

All topics live in **one Raft group** today (spreading them over groups is
task 9's last part). Every publish, subscription change, cursor commit and
retry is a Raft write committed by the one leader, so:

- **Throughput is bounded by the leader.** More data nodes add replicas,
  not write capacity. Run 3 voters (one failure tolerated) or 5 (two), and
  size every data node for the leader's load.
- **A publish is one commit**, and `PublishBatch` puts up to ten messages in
  one; batching is the cheapest capacity there is.
- **Delivery commits too.** A worker commits its cursors and retry state
  once per pass over a partition, not per message, so a busy topic costs
  the leader a commit for each batch of up to 100 records read.
- **Latency is a commit**: a round trip from the leader to a majority.
  Keep voters within one region's latency of each other.

### Disk

The publish log holds each message until every subscription has passed it,
and a FIFO topic with an `ArchivePolicy` for up to 365 days after that:

```
disk ≈ Σ over topics (publish rate × average message size × time kept)
       + Raft log since the last snapshot
```

- A message is at most the topic's `MaximumMessageSize`, 256 KiB by
  default and 1 MiB at most, as on SNS (the `message-size` compatibility
  setting overrides it, up to 16 MiB), plus the SSE envelope when the
  topic is encrypted.
- Time kept is how long the slowest subscription takes to pass the message:
  milliseconds normally, but up to the retry policy's length when an
  endpoint is down (about 23 days for SQS targets, see
  [delivery.md](delivery.md#retries)). Plan for a subscriber being down
  for that long on the topics that matter.
- An archive keeps its log for its retention. Tier it to object storage
  ([configuration.md](configuration.md#archives-in-object-storage)) to keep
  it off the segment disks.
- Every voter keeps its own copy, locally or in a volume, so the cluster's
  total is the per-node figure times the voters.

### Memory

The topic state is in memory on every data node: topics, subscriptions
with their attributes and filter policies, FIFO deduplication records for
five minutes of publishes, and the retry state of every message waiting
for a retry. A subscriber that is down for a long time therefore costs
memory as well as disk, one record per waiting message.

## Delivery

A topic's work is cut into delivery partitions, and one worker holds each
under a lease. `sns_node` gives every topic one log partition and one
subscription bucket, so **one worker delivers a topic**, one send after
another. On the development container of
[measurements.md](measurements.md) that is 600 to 650 deliveries a second
to Kythira SQS, whatever the layout, and it is proportionally less to slow
HTTP endpoints. So:

- more delivery nodes deliver more topics at once, but do not speed up one
  topic. Spread heavy fan-out over several topics;
- a slow HTTP subscriber holds back the other subscriptions of its topic
  only for as long as its timeout (15 s) on each attempt; after that the
  message goes to retry state and the cursor moves on;
- the capacity loop ([configuration.md](configuration.md#delivery-capacity))
  adds and removes delivery nodes by backlog, delivery latency and CPU,
  which is the right signal for many topics, not for one hot one.

Co-located, a worker reads its own replica's log from local disk.
Apart, every read is a query to a data node and every commit a forward,
which costs the data nodes network and CPU per pass; lowering
`SNS_DELIVERY_IDLE_MS` multiplies those idle passes.

## Front ends and gateways

A front end runs the handlers, authorization, filter policy checks on
Subscribe, and SSE sealing (one KMS call per topic every five minutes).
A gateway checks SigV4 and relays. Both scale out: add them to the
gateways' `SNS_FRONT_END_ENDPOINTS` and to the load balancer, and point
every node's `SNS_ENDPOINT` at the address clients reach the gateways
at, since every link a notification carries is built on it.

## Starting points

Until a production-hardware row is in [measurements.md](measurements.md),
these are starting points to measure from, not guarantees:

| Load | Layout |
|---|---|
| Development, client tests | one in-memory node |
| A few hundred publishes a second over a few topics | co-located, 3 nodes |
| Many topics with heavy fan-out, or delivery credentials that must stay off the API nodes | split: 3 data nodes, 2+ front ends, 2+ gateways, delivery nodes sized by the capacity loop |
| Needs to survive two failures | 5 voters in either layout |

Measure with `../tools/sns_load.py` against the layout and hardware you
mean to run, with your fan-out, message sizes and subscribers, before
relying on it.

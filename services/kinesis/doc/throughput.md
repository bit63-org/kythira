# Throughput limits and hot shards per group

Spec task 8 and Requirement 12. This page covers how the limits are
enforced and what one Raft group sustained at the `aws` write limit.

## Enforcement

The `throttling` switch of the compatibility profile turns enforcement on
or off. It is on by default; a stream's tag overrides the cluster setting.

| Limit | Default | Where the bucket lives | Error |
| --- | --- | --- | --- |
| Writes, bytes | 1 MiB/s per shard (data plus partition key) | the group leader that proposes the append | `ProvisionedThroughputExceededException` |
| Writes, records | 1000 records/s per shard | the same leader | the same |
| `GetRecords` calls | 5/s per shard | the node that serves the call | the same |
| `GetRecords` bytes | 2 MiB/s per shard; one call may overdraw it, and the shard then answers throttled until the debt clears | the node that serves the call | the same |
| `GetShardIterator` | 5/s per shard | the node that serves the call | the same |

Each bucket holds one second of capacity and refills continuously, on a
monotonic clock. Buckets idle for a minute are dropped.

Writes:
- A record is admitted while the shard's byte bucket is still positive,
  and is then charged in full, so it can overdraw the bucket and later
  writes wait until the debt clears. Otherwise a 1 MiB record with its
  partition key could never fit a 1 MiB bucket, and AWS accepts one even
  on a shard written to in the last second (seen in the differential
  recordings, [differential.md](differential.md)).
- `PutRecords` admits the longest prefix of each shard's records that fits.
  The rest answer `ProvisionedThroughputExceededException` in place, with
  AWS's message: `Rate exceeded for shard shardId-… in stream S under
  account A.`
- `PutRecord` answers 400 with the same error when its record does not fit.
- A node that is not the leader forwards the append with the admission
  mode. The leader charges its own buckets, and a node that charged before
  learning it was not leader refunds the tokens.
- Buckets live in memory and reset on leader change, so a new leader can
  admit up to one extra second of traffic. AWS documents a similar burst
  tolerance.

Reads are node-local, because any replica serves `GetRecords`. A consumer
that spreads its calls over N nodes can therefore read up to N times the
per-shard read limit. The `GetRecords` message is AWS's: `Rate exceeded
for Shard - A:S:shardId-…`.

### Control-plane call rates

AWS limits most control-plane calls per account, and answers a call past
the rate with `LimitExceededException`. Kythira keeps one bucket per
account and operation (`kinesis_throttle.hpp`'s `control_throttle`), one
second deep like the others, on the node that serves the call:

| Calls a second per account | Operations |
| --- | --- |
| 1 | `DescribeLimits` |
| 5 | `AddTagsToStream`, `CreateStream`, `DecreaseStreamRetentionPeriod`, `DeleteStream`, `DeregisterStreamConsumer`, `DisableEnhancedMonitoring`, `EnableEnhancedMonitoring`, `IncreaseStreamRetentionPeriod`, `ListStreamConsumers`, `ListStreams`, `ListTagsForStream`, `MergeShards`, `RegisterStreamConsumer`, `RemoveTagsFromStream`, `SplitShard` |
| 10 | `DescribeStream` |
| 20 | `DescribeStreamConsumer`, `DescribeStreamSummary` |

- The message is `Rate exceeded for stream S under account A.`, the one
  KCL logs for `DescribeStream`, or `Rate exceeded for account
  A.` for a call that names no stream. The second is not checked against
  AWS: the differential recordings never ran into a rate.
- Clients already back off on it against AWS: botocore (and so the AWS
  CLI) retries Kinesis's `LimitExceededException`, and KCL waits and
  tries again. A client that does neither fails here as it would there.
- Only the cluster's `throttling` setting (`KINESIS_COMPAT=throttling=off`)
  turns these off. A stream's tag does not: the rate is the account's, not
  the stream's.
- Any node serves these calls, so, as with reads, a client spreading them
  over N nodes can make N times the rate.
- Not here: operations AWS limits per stream, shard or consumer
  (`ListShards` at 1000 a second per stream, `SubscribeToShard`), and
  limits per rolling day. `UpdateStreamMode`'s two a day is enforced from
  the catalog. `LimitExceededException` is also the answer for the
  account's shard limit and the consumer limits.

## Measurement: hot shards in one group

The question is how many shards one Raft group can hold at the full `aws`
write limit, with batching and group commit.

**Setup** (2026-11-10):
- Three `kinesis_gateway_node` processes, built at `-O1`, in one cloud
  sandbox: 4 vCPUs, 16 GB, one shared virtual disk.
- Plain HTTP and one Raft group (no `KYTHIRA_SHARD_CUTS`).
- Throttling on.
- One boto3 process per shard offers 1.25 MiB/s to its shard: 25 records
  of 10 KiB every 200 ms, `ExplicitHashKey` pinned to the shard, each call
  sent to the next node in turn.
- The driver is not in the tree. Each run lasts 30 s. The buckets start
  full, so an unconstrained shard reads 1.033 MiB/s over 30 s.

| Shards in the group | Accepted per shard (min / mean MiB/s) | Group total MiB/s | `PutRecords` p50 / p99 |
| --- | --- | --- | --- |
| 1 (15 s run) | 1.053 / 1.053 | 1.05 | 19 / 69 ms |
| 2 | 1.027 / 1.027 | 2.05 | 22 / 98 ms |
| 4 | 1.026 / 1.027 | 4.11 | 24 / 242 ms |
| 8 | 0.928 / 0.934 | 7.47 | 43 / 1138 ms |
| 16 | 0.424 / 0.445 | 7.12 | 115 / 4865 ms |

**Result:** one group holds **4 hot shards** at the `aws` write limit on
this machine. At 8 shards it delivers 93% of the limit per shard. Past
that, the group total stays near 7.5 MiB/s and latency grows.
- The ceiling is the disk, not the CPU. During the 8-shard run the host
  showed about 24% I/O wait and 50% idle CPU.
- All three replicas fsync the Raft log and their segments to the same
  virtual disk, so each accepted MiB costs about six MiB of synchronous
  writes on this host.
- Nodes on separate disks should hold more. That needs a re-run on real
  instances, which is real-cloud spend and waits for approval.
- Leader memory peaked at about 1.1 GB RSS during these runs and stayed
  there in a later run, so it is allocator high-water, not growth.

The tiling guidance follows from this: plan for **at most 4 shards at the
full write limit per group**, cut with `KYTHIRA_SHARD_CUTS` today and with
the elastic split policy once resharding (task 11) lands. Shards below the
limit share a group in proportion.

## Measurement: co-located against the four-way split

The question is what splitting the layers
([independent-layers.md](independent-layers.md)) costs a call, and whether
it changes how many hot shards one group holds.

**Setup** (2027-01-01):
- The same kind of sandbox as the row above: 4 vCPUs, 16 GB, one shared
  virtual disk, every process on it, plain HTTP, one Raft group,
  throttling on, `-O1` build.
- **Co-located:** three nodes with every role. Clients send each call to
  the next node in turn.
- **Split:** three data nodes, three segment nodes
  (`KINESIS_SEGMENT_NODES`), one front end and one gateway, found
  through `KINESIS_MEMBERSHIP`. Clients call the gateway.
- Latency: one client, 500 rounds of one 1 KiB `PutRecord` then one
  `GetRecords` on its shard, paced at the `GetRecords` limit.
- Throughput: the load of the row above (one boto3 process per shard
  offering 1.25 MiB/s), 30 s per run. The driver is not in the tree.

| Layout | `PutRecord` p50 / p99 | `GetRecords` p50 / p99 |
| --- | --- | --- |
| Co-located | 3.8 / 5.5 ms | 1.4 / 2.0 ms |
| Split | 5.8 / 7.9 ms | 3.3 / 4.4 ms |

| Hot shards | Co-located: per shard min / mean MiB/s, `PutRecords` p50 / p99 | Split: the same |
| --- | --- | --- |
| 4 | 1.027 / 1.027, 32 / 60 ms | 1.026 / 1.027, 45 / 304 ms |
| 8 | 1.027 / 1.028, 38 / 284 ms | 1.026 / 1.026, 71 / 338 ms |
| 16 | 0.538 / 0.544, 73 / 4921 ms (a fresh cluster: 0.624 / 0.640, 45 / 5415 ms) | 1.023 / 1.025, 102 / 268 ms (again: 1.024 / 1.026, 92 / 189 ms) |

**Result:**
- The split adds about 2 ms to a call: one more hop for a read (gateway
  to front end to data node) and, for a write, the hop plus a call to a
  segment node per barrier. The added percentiles stay tight.
- Co-located now holds **8 hot shards** at the write limit on this
  machine, where the row above held 4 on a sandbox of the same size; this
  run does not say whether the node or the host changed. At 16 it
  delivers 54-64% of the limit, with the same multi-second p99 as
  before.
- The split held **16** at the limit in both runs, with p99 under 0.35 s.
  During those runs the host wrote about 69 MB/s to the disk with 35-40%
  idle CPU; the co-located 16-shard run wrote 110-135 MB/s, read back up
  to 39 MB/s, and had 45-65% idle CPU, so it was waiting on the disk.
  Why the co-located layout writes almost twice the bytes for fewer
  accepted records is not established yet. Until it is, size groups by
  the co-located figure (8), and treat the split's headroom as a
  measurement on one shared disk rather than a planning number.
- Separate disks per node (the re-run the row above asks for) need real
  instances, which is real-cloud spend and waits for approval.

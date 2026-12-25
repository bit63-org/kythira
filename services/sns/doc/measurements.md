# Measurements

`.kiro/specs/sns-compatible-notifications/` Requirement 12.5: publish
latency, and delivery latency and throughput by fan-out, co-located and
split. `../tools/sns_load.py` takes one row; `../tools/sns_measure.sh`
starts a layout on one host and takes the standard set.

## How a row is taken

```
AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... \
  services/sns/tools/sns_load.py http://n1:9911,http://n2:9911,http://n3:9911 \
  http://sqs:9324 [--fanout 4] [--http] [--fifo] [--rate 100] \
  --publishers 8 --seconds 10 --markdown

# or every row below, on a layout started on this host
SNS_NODE=build/sns_node SQS_NODE=build/sqs_node \
  services/sns/tools/sns_measure.sh single|colocated|split
```

- Each run makes a fresh topic with `--fanout` raw SQS subscriptions to
  queues on a Kythira `sqs_node` (and with `--http` one raw HTTP
  subscription to an endpoint the tool serves), and deletes them after.
- **Publish**: the publishers call `Publish` (one 256-byte message each)
  for the duration, as fast as they go or at `--rate` publishes a second
  between them. Throughput is messages a second; latency is per call.
- **Delivery**: a consumer per queue loops `ReceiveMessage` (10 at most,
  1 s wait) and `DeleteMessageBatch` until every message has reached every
  subscription. Delivery latency is a message's arrival at the consumer
  less its publish time, so it includes the consumer's receive.
  Throughput is deliveries (messages times subscriptions) a second over
  the whole run, the drain included.
- Publishers spread round robin over the endpoints given.
- The tool fails if any subscription misses a message.

## Rows

All rows come from one 4-vCPU development container (Xeon 2.1 GHz,
15 GiB), with the load generator (Python, boto3), the SQS node and its
consumers on the same host. They are useful for comparing layouts and
catching regressions, not for sizing. The durable layouts run on the
container's disk over loopback, plaintext; the split layout is the client
suite's (`../tests/clients/run_suite.sh`): a gateway, a front end, a
delivery node, one data node and one segment node, so it replicates
nothing.

Every row has 8 publishers. "at 100/s" rows hold publishing to 100 a
second, so their latencies are those of an unloaded cluster; the others
publish as fast as the publishers go.

| Layout | Topic | Subscriptions | Publishers | Publish msg/s | Publish p50 / p99 ms | Deliveries/s | Delivery p50 / p99 ms |
|---|---|---|---|---|---|---|---|
| in-memory, 1 node | standard | 1 SQS | 8 at 100/s | 100 | 2.1 / 4.2 | 91 | 3.9 / 8.9 |
| in-memory, 1 node | standard | 4 SQS | 8 at 100/s | 100 | 8.5 / 25.2 | 362 | 19.7 / 42.1 |
| in-memory, 1 node | standard | 1 SQS | 8 | 541 | 13.2 / 40.1 | 457 | 2033.2 / 4811.1 |
| in-memory, 1 node | standard | 4 SQS | 8 | 414 | 16.9 / 52.2 | 643 | 7349.4 / 14678.8 |
| in-memory, 1 node | FIFO | 1 SQS | 8 at 100/s | 100 | 2.0 / 4.0 | 91 | 3.9 / 6.0 |
| in-memory, 1 node | FIFO | 1 SQS | 8 | 548 | 13.0 / 38.0 | 287 | 3381.6 / 7454.5 |
| in-memory, 1 node | standard | 1 SQS + HTTP | 8 at 100/s | 100 | 2.0 / 5.4 | 174 | 4.7 / 9.5 |
| co-located, 3 nodes | standard | 1 SQS | 8 at 100/s | 100 | 6.4 / 13.3 | 90 | 101.1 / 206.9 |
| co-located, 3 nodes | standard | 4 SQS | 8 at 100/s | 100 | 10.9 / 27.9 | 360 | 118.1 / 224.5 |
| co-located, 3 nodes | standard | 1 SQS | 8 | 436 | 17.1 / 40.7 | 396 | 50.2 / 200.2 |
| co-located, 3 nodes | standard | 4 SQS | 8 | 336 | 21.6 / 54.5 | 589 | 6923.3 / 11801.1 |
| co-located, 3 nodes | FIFO | 1 SQS | 8 at 100/s | 100 | 7.1 / 15.3 | 90 | 110.0 / 205.3 |
| co-located, 3 nodes | FIFO | 1 SQS | 8 | 352 | 21.2 / 47.9 | 295 | 263.2 / 1104.2 |
| co-located, 3 nodes | standard | 1 SQS + HTTP | 8 at 100/s | 100 | 7.5 / 17.6 | 174 | 104.6 / 207.2 |
| co-located, 3 nodes, idle 50 ms | standard | 1 SQS | 8 at 100/s | 100 | 7.0 / 15.2 | 90 | 33.6 / 58.8 |
| split: 5 layers | standard | 1 SQS | 8 at 100/s | 100 | 5.3 / 13.0 | 90 | 109.0 / 208.0 |
| split: 5 layers | standard | 4 SQS | 8 at 100/s | 100 | 9.5 / 27.8 | 361 | 97.5 / 234.5 |
| split: 5 layers | standard | 1 SQS | 8 | 480 | 15.6 / 36.2 | 435 | 87.3 / 628.3 |
| split: 5 layers | standard | 4 SQS | 8 | 379 | 19.5 / 51.1 | 621 | 7114.1 / 13315.7 |
| split: 5 layers | FIFO | 1 SQS | 8 at 100/s | 100 | 5.4 / 9.0 | 91 | 109.9 / 208.3 |
| split: 5 layers | FIFO | 1 SQS | 8 | 464 | 16.1 / 39.0 | 298 | 1929.8 / 5609.8 |
| split: 5 layers | standard | 1 SQS + HTTP | 8 at 100/s | 100 | 5.7 / 11.5 | 172 | 104.8 / 211.2 |
| split: 5 layers, idle 50 ms | standard | 1 SQS | 8 at 100/s | 100 | 5.0 / 8.3 | 91 | 34.6 / 270.3 |

Taken 2026-12-25 at commit `dd0df4f2` (the real-cloud bundle's branch).
Reading them:

- **Publish latency is a commit.** On one in-memory node a publish costs
  about 2 ms; on three durable nodes about 6 to 7 ms, a Raft round trip
  over loopback plus the forward to the leader that two of every three
  calls take. The split layout's publish crosses the gateway and the
  front end but commits on one voter, so it lands between the two.
- **Durable delivery waits for its next pass.** A delivery worker on a
  durable node is not woken by a publish: it looks at the log every
  `SNS_DELIVERY_IDLE_MS` (200 ms by default) after a pass that found
  nothing, so an unloaded cluster delivers in about half that on average
  and the full wait at p99. That is the 100 / 200 ms floor of the durable
  rows at 100 a second; at 50 ms (the "idle 50 ms" rows) it drops to
  about 34 ms. The in-memory node wakes its worker on each publish,
  hence its 4 ms. Lower the setting for latency at the cost of more idle
  reads of the topic state (on a delivery node apart, each is a query to
  a data node). Under load the worker never idles, which is why the
  co-located row at full speed shows a lower p50 than the one at 100 a
  second.
- **One worker delivers a topic.** `sns_node` gives every topic one log
  partition and one subscription bucket, so one delivery partition, held
  by one worker at a time, which sends one `SendMessage` (or HTTP POST)
  after another. On this host that worker delivers 600 to 650 messages a
  second whatever the layout: fan-out 1 keeps up with the publishers,
  fan-out 4 does not, and the backlog drains after the publishers stop,
  which is the seconds of delivery latency in those rows. More delivery
  nodes deliver more topics at once; they do not speed up one topic
  ([layers.md](layers.md#delivery)).
- **FIFO delivery meets the FIFO queue's limit.** Kythira SQS, like SQS,
  takes 300 `SendMessage` calls a second per FIFO queue without high
  throughput mode ([../../sqs/doc/layers.md](../../sqs/doc/layers.md#front-ends)),
  and a delivery is one call, so FIFO rows at full speed deliver just under
  300 a second and the rest waits, throttled and retried. A FIFO queue in
  high throughput mode lifts that limit.
- **Fan-out costs publishers too** on this host: at 100 a second, four
  subscriptions double or triple publish latency because the worker's
  sends, the SQS node and the consumers take the same four vCPUs. On
  separate delivery and SQS machines that should not happen; nothing here
  measures it.

A row on production hardware (local NVMe, the generator, SQS and
subscribers on other machines, real TLS) belongs in this table before
anyone sizes a cluster from it.

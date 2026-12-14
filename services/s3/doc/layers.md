# Layers, layouts and sizing

`.kiro/specs/s3-compatible-storage/` Requirements 14, 17.6 and 18.1.

## The four layers

Every S3 node is one binary; `KYTHIRA_S3_ROLES` says which layers it runs
(`include/kythira/s3/s3_roles.hpp`):

| Layer | Does | Holds | Costs |
|---|---|---|---|
| `gateway` | the client protocol: TLS, SigV4, the body checked against its signature; hands each call to a front end chosen by key prefix | nothing | CPU (TLS, hashing every byte) |
| `front_end` | authorization, the S3 handlers, chunking, SHA-256 and MD5, encryption, the write and read paths | nothing | CPU (hashing and AES-GCM on every byte), memory per call in flight |
| `metadata` | the object index on Raft (RocksDB), the change log, and the leader-side workers (sweeps, lifecycle, notifications, replication, placement moves) | the index | fsync latency, a little CPU; kilobytes per object |
| `blobs` | a chunk store | object bytes | disk capacity and throughput, network |

## Layouts

- **Co-located**: every node runs all four. Three nodes are a cluster;
  chunks live on the index group's replicas. The simplest to run and, on
  the measurements below, the fastest per node.
- **Four-way split**: gateways, front ends, metadata nodes and a blob pool,
  each scaled on its own. Chosen when one resource runs out before the
  others: blob capacity grows without growing the Raft group; gateways and
  front ends scale with request CPU and can be replaced freely, since they
  hold no state.
- Anything in between serves too: gateways in front of co-located nodes,
  or co-located nodes over a blob pool. A node refuses to start with a set
  of roles that has no way to serve and says what is missing.

Moving between layouts is live, layer by layer, in both directions
([migration-runbook.md](migration-runbook.md)).

## Measurement

`tools/measure/measure_layouts.sh` starts `tests/conformance/layout.py`'s
co-located layout (one node, every role) and its four-way split (a
gateway, a front end, a metadata node and three blob nodes with three
copies, write quorum two, every hop over mutual TLS), one after the other,
both with the index in memory on one metadata node (no
`KYTHIRA_S3_RAFT_PEERS`), so a PUT's latency here leaves out a Raft
commit's replication and fsync,
and runs `tools/measure/s3_measure.py` against each: eight boto3 clients
PUT objects of one size for 15 s, then GET them back for 15 s. Latency is
from the call to the last byte; nothing is retried, and there were no
errors.

One run on a four-core Xeon at 2.1 GHz with 15 GiB, every node and the
clients on that host, `s3_gateway_node` built `-O2` with g++ 13 at
d678d02 (2026-12-13):

| Layout | Size | PUT req/s / MiB/s | PUT p50 / p90 / p99 ms | GET req/s / MiB/s | GET p50 / p90 / p99 ms | Errors |
|---|---|---|---|---|---|---|
| co-located | 4 KiB | 404.0 / 1.6 | 19.2 / 27.6 / 36.4 | 551.0 / 2.2 | 12.6 / 25.9 / 42.0 | 0 |
| co-located | 64 KiB | 353.9 / 22.1 | 21.9 / 31.5 / 41.8 | 478.1 / 29.9 | 15.5 / 26.6 / 40.7 | 0 |
| co-located | 1 MiB | 181.2 / 181.2 | 43.5 / 61.6 / 80.7 | 227.2 / 227.2 | 34.9 / 42.6 / 49.7 | 0 |
| co-located | 8 MiB | 36.0 / 287.8 | 218.2 / 276.0 / 332.6 | 50.7 / 405.4 | 160.8 / 188.2 / 225.4 | 0 |
| co-located | 64 MiB | 4.7 / 300.5 | 1644.2 / 1887.2 / 2025.5 | 5.0 / 322.3 | 1536.4 / 1760.1 / 2015.2 | 0 |
| split | 4 KiB | 72.3 / 0.3 | 110.0 / 135.0 / 161.1 | 101.2 / 0.4 | 79.0 / 98.1 / 112.2 | 0 |
| split | 64 KiB | 69.4 / 4.3 | 114.9 / 138.5 / 166.3 | 104.3 / 6.5 | 77.0 / 96.2 / 111.2 | 0 |
| split | 1 MiB | 42.1 / 42.1 | 185.3 / 232.7 / 355.2 | 87.1 / 87.1 | 91.1 / 115.2 / 132.2 | 0 |
| split | 8 MiB | 11.5 / 92.3 | 688.9 / 787.2 / 890.8 | 30.2 / 241.6 | 258.3 / 326.3 / 384.2 | 0 |
| split | 64 MiB | 1.6 / 101.5 | 4916.5 / 5524.4 / 5784.4 | 4.0 / 259.1 | 1958.7 / 2157.4 / 2362.8 | 0 |

What it says:

- **On one host the split cannot win**: its six processes and the clients
  share four cores, and the split does strictly more work per request
  (more hops, three copies of every chunk instead of one). The numbers
  compare the layouts' costs, not what a split cluster on its own machines
  delivers.
- **Small objects in the split pay a fixed cost per hop.** With one client,
  a 4 KiB GET took 1.8 ms co-located and 27 ms split (PUT 2.6 ms and 33
  ms). When this was measured, the internal client
  (`raft/mtls_https_client.hpp`) opened a new connection, with a
  mutual-TLS 1.3 handshake, for every request, and a split request makes
  several (gateway to front end, front end to the metadata node, front end
  to each blob node). The client now keeps connections between requests
  (`pooled_per_endpoint` and `pool_idle` in its `client_config`); on
  loopback that took a small request from about 2.1 ms to 0.06 ms. The
  table predates it: re-run `measure_layouts.sh` for current split
  numbers.
- **Large objects are bound by bytes.** Co-located PUTs level off near 300
  MiB/s: every byte is received over TLS, hashed with SHA-256 for the
  signature, MD5 for the ETag and SHA-256 again for the chunk name, and
  sealed with AES-GCM, on cores the clients share. The split's PUTs
  (about 100 MiB/s) also stream each body from gateway to front end and
  write three copies over internal TLS. These runs waited for every copy,
  not just the write quorum; a PUT now goes on at the quorum and lets the
  last copy finish in the background ([durability.md](durability.md)),
  which takes the slowest copy off every PUT's latency.
  `KYTHIRA_S3_WAIT_ALL_COPIES=1` reproduces the measured behaviour.
- **GETs scale better than PUTs** in both layouts: a read verifies one
  copy and opens it, with no Raft commit.

Re-run on the hardware you plan to deploy before sizing from these.

## Sizing

- **Blob capacity**: raw disk = stored bytes × copies (3 by default, in
  either placement), plus headroom for a failed node's copies to be
  rebuilt elsewhere (at least one node's worth) and for the sweep grace
  (`KYTHIRA_S3_SWEEP_GRACE_SECONDS`, one hour of overwritten and deleted
  bytes by default).
- **Metadata**: a few kilobytes of index per object version plus the
  change log for buckets with notifications or replication. Put the Raft
  log and RocksDB on the lowest-latency disk you have: every PUT and
  DELETE waits for one Raft commit.
- **Gateways and front ends**: CPU for TLS and hashing grows with bytes;
  from the table, budget roughly one core per 100 MiB/s of PUT traffic
  through a front end, and add nodes rather than cores past that, since
  they hold no state. Memory per call is bounded by streaming (a chunk per
  call in flight), not by object size.
- **Network**: in the split a PUT's bytes cross the network once into the
  gateway, once to the front end and once per copy to the blob nodes, so
  plan internal bandwidth at about four times the client write rate.
  Co-located, the node that takes the PUT holds one copy itself when it is
  one of the group's replicas, so the bytes cross once in and once to each
  other replica.

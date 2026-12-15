# khold measurements

Rows for `.kiro/specs/khold-block-service/` task 23 (Requirement 20.6).
Each row comes from `khold_testctl bench`: `qd` workers with one request
outstanding each, random 4 KiB or sequential 1 MiB I/O over the first
64 MiB of a two-group volume, latencies over the measured window after a
one-second warm-up.

`services/khold/docker/cluster/run.sh BIN_DIR bench` produces the whole
table: four `khold_node` containers on one host (two data members and the
witness of each group, plus a gateway-only node), first co-located, then
split with the initiator talking to the gateway alone. The khold Module
workflow runs it on every change and puts the rows on the job summary
(5-second windows there); numbers from a shared runner only show trends.

## Loopback, one host

Four cores, Docker, 10-second windows (4 seconds for the first table),
one volume.

### Baseline (2026-12-15, before task 24)

| layout | pattern | io KiB | qd | IOPS | MiB/s | p50 us | p99 us |
|---|---|---|---|---|---|---|---|
| co-located | randread | 4 | 1 | 216 | 0.8 | 4743 | 6842 |
| co-located | randwrite | 4 | 1 | 190 | 0.7 | 5405 | 8347 |
| co-located | seqread | 1024 | 1 | 39 | 38.8 | 10831 | 125563 |
| co-located | seqwrite | 1024 | 1 | 17 | 17.0 | 62891 | 154825 |
| co-located | randread | 4 | 32 | 4832 | 18.9 | 6606 | 10048 |
| co-located | randwrite | 4 | 32 | 913 | 3.6 | 30343 | 77167 |
| co-located | seqread | 1024 | 32 | 801 | 800.8 | 26634 | 115190 |
| co-located | seqwrite | 1024 | 32 | 104 | 104.5 | 278041 | 411519 |
| split | randread | 4 | 1 | 139 | 0.5 | 6433 | 10129 |
| split | randwrite | 4 | 1 | 124 | 0.5 | 8408 | 12758 |
| split | seqread | 1024 | 1 | 26 | 25.5 | 18680 | 107359 |
| split | seqwrite | 1024 | 1 | 16 | 16.2 | 68557 | 152966 |
| split | randread | 4 | 32 | 3324 | 13.0 | 9171 | 14825 |
| split | randwrite | 4 | 32 | 759 | 3.0 | 38254 | 81099 |
| split | seqread | 1024 | 32 | 410 | 410.0 | 75298 | 154538 |
| split | seqwrite | 1024 | 32 | 97 | 96.8 | 263497 | 526656 |

### After the node loop wakes on work (2026-12-15, task 24)

The node's driving thread used to sleep a fixed 2 ms turn between
passes, and a request crosses several passes (frame in, gateway
dispatch, Raft send, apply, answer), so a lone request paid about 5 ms
before any disk or network time. The inbox now wakes the thread when
work is posted, and the Raft host ticks at the end of each pass so what
the pass proposed is sent at once. Same harness, 4-second windows:

| layout | pattern | io KiB | qd | IOPS | MiB/s | p50 us | p99 us |
|---|---|---|---|---|---|---|---|
| co-located | randread | 4 | 1 | 2601 | 10.2 | 352 | 1041 |
| co-located | randwrite | 4 | 1 | 483 | 1.9 | 1957 | 3903 |
| co-located | seqread | 1024 | 1 | 45 | 44.8 | 5027 | 128434 |
| co-located | seqwrite | 1024 | 1 | 18 | 18.2 | 61560 | 121740 |
| co-located | randread | 4 | 32 | 9464 | 37.0 | 3219 | 7829 |
| co-located | randwrite | 4 | 32 | 828 | 3.2 | 33884 | 89490 |
| co-located | seqread | 1024 | 32 | 806 | 805.8 | 25802 | 115441 |
| co-located | seqwrite | 1024 | 32 | 98 | 98.2 | 288998 | 644539 |
| split | randread | 4 | 1 | 1776 | 6.9 | 523 | 1463 |
| split | randwrite | 4 | 1 | 413 | 1.6 | 2207 | 5706 |
| split | seqread | 1024 | 1 | 31 | 31.2 | 18061 | 133808 |
| split | seqwrite | 1024 | 1 | 19 | 18.8 | 60414 | 142874 |
| split | randread | 4 | 32 | 7457 | 29.1 | 4109 | 8803 |
| split | randwrite | 4 | 32 | 826 | 3.2 | 36500 | 73776 |
| split | seqread | 1024 | 32 | 393 | 393.2 | 79160 | 164012 |
| split | seqwrite | 1024 | 32 | 93 | 93.2 | 298262 | 529182 |

QD1 random reads went from 216 to 2,601 IOPS (p50 4.7 ms to 0.35 ms)
and QD1 random writes from 190 to 483 IOPS. Deep-queue random reads
nearly doubled. 1 MiB writes did not move: they are bound elsewhere
(see below).

## Not done yet in task 24

- Pipelined replication. Kythira Raft keeps one entry-carrying
  AppendEntries in flight per follower (`_append_in_flight` in
  `include/raft/raft.hpp`), so deep write queues wait on one round trip
  per batch; QD32 random writes stay near 830 IOPS. Pipelining is a
  change to the shared Raft core and is left for its own piece of work.
- 1 MiB writes run at about 18 MiB/s per stream. A stack sample of the
  nodes during the run shows them mostly idle (waiting on peers), so the
  cost is round trips, not CPU; a per-hop trace is the next step.
- `io_uring` scatter-gather: the block store already writes each part
  with one `pwrite` for the data and one for its entries, so there is
  nothing to gather on the write path today; `io_uring` matters once
  many parts are in flight per drive, which needs the pipelining above.
- Kernel TLS: the hold listener and the forward link use Boost.Asio's
  SSL stream, which runs OpenSSL over memory BIOs, so OpenSSL's kTLS
  (which needs a socket BIO) cannot engage. Using it means a socket-BIO
  stream for the hold wire.

## Not measured yet

- Many volumes at once, and khold beside hold on the same hosts: the
  harness runs one khold volume; hold rows need a hold node in the
  cluster scenario.
- 1 GbE and 25 GbE hardware rows: they need Clark's go per run.
- The default stripe unit (design open question 1) and whether a
  25 GbE `provisioned` volume needs `G` ≥ 3 are settled from hardware
  rows, not loopback ones.

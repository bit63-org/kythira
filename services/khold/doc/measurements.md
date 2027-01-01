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

### Many volumes at once (2027-01-01)

`run.sh bench` now also runs the queue-depth-32 rows on four volumes
(`KHOLD_BENCH_VOLUMES`), each with its own two groups on the same three
servers and its own initiator, all four measured at once. The row sums
IOPS and MiB/s and gives the worst volume's p50 and p99. The co-located
rows of the same run, one volume, beside them (4-second windows):

| layout | pattern | io KiB | qd | IOPS | MiB/s | p50 us | p99 us |
|---|---|---|---|---|---|---|---|
| co-located | randread | 4 | 32 | 4362 | 17.0 | 7306 | 11531 |
| co-located | randwrite | 4 | 32 | 947 | 3.7 | 31174 | 74624 |
| co-located | seqread | 1024 | 32 | 364 | 363.8 | 90003 | 154548 |
| co-located | seqwrite | 1024 | 32 | 39 | 39.2 | 580718 | 1082363 |
| 4 volumes | randread | 4 | 32 | 6576 | 25.7 | 19526 | 31954 |
| 4 volumes | randwrite | 4 | 32 | 934 | 3.6 | 136763 | 228076 |
| 4 volumes | seqread | 1024 | 32 | 316 | 315.5 | 378507 | 582872 |
| 4 volumes | seqwrite | 1024 | 32 | 36 | 35.8 | 1578288 | 3335439 |

Four volumes share what one gets rather than adding to it: random
reads gain half again, random writes stay where one volume's are, and
each volume's latency grows about fourfold. On one four-core host the
three servers, four initiators and the runtime share the same cores,
so these rows show that many volumes run side by side correctly and
fairly, not what separate servers would carry. The co-located 1 MiB
write row moves between about 40 and 100 MiB/s from run to run on this
host, so compare rows over several runs, not one.

### Pipelined replication (2027-01-01, task 24)

The Raft core can keep several AppendEntries batches in flight to a
follower (`raft_configuration::_max_appends_in_flight`), and khold_node
sets 2 (`KYTHIRA_KHOLD_APPENDS_IN_FLIGHT`). A batch is only sent behind
a full one (100 entries or 4 MiB), so small writes still coalesce into
one batch per round trip. Queue-depth-32 write rows by window, one run
each, 4-second windows:

| layout | window | pattern | io KiB | qd | IOPS | MiB/s | p50 us | p99 us |
|---|---|---|---|---|---|---|---|---|
| co-located | 1 | randwrite | 4 | 32 | 1046 | 4.1 | 22910 | 79337 |
| co-located | 1 | seqwrite | 1024 | 32 | 61 | 61.0 | 429226 | 760591 |
| split | 1 | randwrite | 4 | 32 | 815 | 3.2 | 33298 | 87714 |
| split | 1 | seqwrite | 1024 | 32 | 71 | 70.8 | 364494 | 690346 |
| co-located | 2 | randwrite | 4 | 32 | 929 | 3.6 | 28319 | 82879 |
| co-located | 2 | seqwrite | 1024 | 32 | 77 | 76.8 | 360788 | 633550 |
| split | 2 | randwrite | 4 | 32 | 822 | 3.2 | 31378 | 102737 |
| split | 2 | seqwrite | 1024 | 32 | 69 | 69.2 | 382949 | 846088 |
| co-located | 4 | randwrite | 4 | 32 | 1045 | 4.1 | 23848 | 73440 |
| co-located | 4 | seqwrite | 1024 | 32 | 76 | 75.8 | 308335 | 752550 |
| split | 4 | randwrite | 4 | 32 | 941 | 3.7 | 26346 | 72518 |
| split | 4 | seqwrite | 1024 | 32 | 69 | 69.2 | 403137 | 646615 |
| co-located | 8 | randwrite | 4 | 32 | 1044 | 4.1 | 23308 | 72993 |
| co-located | 8 | seqwrite | 1024 | 32 | 26 | 25.8 | 324419 | 1838696 |
| split | 8 | randwrite | 4 | 32 | 944 | 3.7 | 27529 | 76710 |
| split | 8 | seqwrite | 1024 | 32 | 18 | 18.0 | 353486 | 819223 |

Without the full-batch rule the first version made things worse:
windows of 4 and 8 sent every few 4 KiB writes as a request of their
own, each synced apart on the follower; requests queued past khold's
500 ms RPC timeout, retries reset connections, and split random writes
fell to 28 IOPS. With the rule, 4 KiB writes are level at every
window, and a window of 8 still loses on 1 MiB writes, where eight full
4 MiB batches queue at a follower that applies one at a time. Windows
of 2 and 4 gain on co-located 1 MiB writes, by about a quarter in this
run, but that is inside this host's run-to-run spread for that row (40
to 100 MiB/s); the loopback has almost no round trip to hide. 2 is the
default because it never lost and keeps the queue at a follower short;
the 25 GbE rows are where the window is settled.

## Not done yet in task 24

- 1 MiB writes run at about 18 MiB/s per stream. A stack sample of the
  nodes during the run shows them mostly idle (waiting on peers), so the
  cost is round trips, not CPU; a per-hop trace is the next step.

Both items below wait for the first 25 GbE hardware rows, which show
whether either matters (decided 2027-01-01; can be reversed).

- `io_uring` scatter-gather: the block store already writes each part
  with one `pwrite` for the data and one for its entries, so there is
  nothing to gather on the write path today. It matters once many
  parts are in flight per drive, which needs the store's apply path to
  submit writes asynchronously (it applies one part at a time on the
  node's driving thread), a completion path back into the group, a
  `preadv`/`pwritev` fallback where io_uring is missing or refused
  (containers often refuse it), and `liburing` as a QUIET optional
  dependency (`KYTHIRA_HAS_LIBURING`, `DEPENDENCIES.md`).
- Kernel TLS: the hold listener and the forward link use Boost.Asio's
  SSL stream, which runs OpenSSL over memory BIOs, so OpenSSL's kTLS
  (which needs a socket BIO and `SSL_OP_ENABLE_KTLS`) cannot engage.
  Using it means a stream for the hold wire that gives OpenSSL the
  socket itself and waits on readiness through Asio, falling back to
  user-space TLS when the kernel has no `tls` ULP
  (`/proc/sys/net/ipv4/tcp_available_ulp`; the cloud build container has none, so
  only hardware hosts can test it), and NIC offload only where the
  card supports it.

## Not measured yet

- khold beside hold on the same hosts: hold rows need a hold node in
  the cluster scenario.
- 1 GbE and 25 GbE hardware rows: they need Clark's go per run.
- The default stripe unit (design open question 1) and whether a
  25 GbE `provisioned` volume needs `G` ≥ 3 are settled from hardware
  rows, not loopback ones.

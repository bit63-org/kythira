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

## Not measured yet

- Many volumes at once, and khold beside hold on the same hosts: the
  harness runs one khold volume; hold rows need a hold node in the
  cluster scenario.
- 1 GbE and 25 GbE hardware rows: they need Clark's go per run.
- The default stripe unit (design open question 1) and whether a
  25 GbE `provisioned` volume needs `G` ≥ 3 are settled from hardware
  rows, not loopback ones.

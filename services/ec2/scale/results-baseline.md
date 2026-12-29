# Scale harness results

Hand runs of the scenarios that do not run in CI, recorded on
2026-12-29 on an 8-core cloud container (`ec2_sim_fleet` built with
g++ 14 at `-O2`). Counts are deterministic for a scenario and seed; only
`wall_s` and the placement latencies depend on the machine.

## Baseline: the design on main

Per-server signed frames, usage committed with every other report, no
brake on silence. This is what `baseline.json`'s first record measured
and what the spec's later tasks are compared against.

| Scenario | Servers | Wall | Signatures | Committed | Link to helms | Placement p99 | Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| `fleet-100k` | 100,000 | 18.8 s | 92,028 (4,601/s) | 91.6 MB | 62.9 MB | 13.0 ms | 200,000 usage reports, 17.6 MB of them committed |
| `autoscaling-vpc` | 2,000 | 462 s | 200,000 (20,000/s) | 44.8 GB | 22.4 GB | 1.6 ms | one 4,000-NIC VPC, 100 changes; every change signs one frame per member |
| `fleet-restart` | 20,000 | 2.6 s | 13,817 | 20.3 MB | 11.4 MB | 2.8 ms | 20,000 reconnects; 5.3 MB of usage committed |
| `mass-silence` | 20,000 | 2.3 s | 13,774 | 16.9 MB | 9.5 MB | 2.2 ms | 2,000 silence actions (a tenth of the fleet failed over); 535 changes not live on the silent servers |

## With this spec's tasks 2-6, 10 and 11

The same scenarios with the new modes switched on (`vpc_mode: stream`,
`usage_mode: stream`, `silence_brake: true`).

| Scenario | Wall | Signatures | Committed | Link to helms | Live everywhere p99 | Against the baseline |
|---|---:|---:|---:|---:|---:|---|
| `autoscaling-vpc-stream` | 7.2 s | 50 | 30.1 MB | 24.8 MB | 100 ms | 4,000× fewer signatures, 1,500× fewer committed bytes; one signed delta per coalescing window, shared through outbox references |
| `fleet-100k` with both streams | 18.4 s | 7,711 (386/s) | 36.6 MB | 26.7 MB | 100 ms | 12× fewer signatures, 2.5× fewer committed bytes, no usage in Raft (200,000 records on the stream) |
| `fleet-restart-usage-stream` | 3.0 s | 13,817 | 14.3 MB | 11.4 MB | n/a | 29% fewer committed bytes: no usage committed, and 17,902 of 20,000 reconnect inventories matched the committed digest and were acknowledged by sequence number only |
| `mass-silence-braked` | 4.4 s | 13,791 | 16.8 MB | 9.4 MB | n/a | 0 silence actions (27,951 refused, mass silence entered twice and alarmed) instead of 2,000 failovers |

`changes_not_live` stays 0 in every stream run. In the silence runs it
counts changes the silent servers could not apply, the same with and
without the brake.

What these runs do not measure yet: placement at 1M servers (task 9's
capacity index), lookups (task 7), ClientToken groups (task 8) and the
placement driver (task 12), which need the EC2 instance path (EC2 task
13). Task 15 records every scenario again once those land.

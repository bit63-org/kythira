# EC2 controller scale

The pieces of `.kiro/specs/ec2-controller-scale/` that are not part of
the EC2 API itself: the scale harness, its scenarios and baseline, and the
CMake list of the spec's tests (`CMakeLists.txt`, entered from
`../tests/CMakeLists.txt`). Everything here needs `KYTHIRA_EC2_FLEET`.

## The scale harness (task 1, Requirement 11)

`include/kythira/ec2/ec2_scale_harness.hpp` simulates one cell: a
`scale_helm` per server on the real link (`link_session`, antikythera's
record and report codecs) against the controller's real state machines
(server groups, network group, catalog), the network publisher and a
counting signer. Its file comment says exactly what is real and what is a
model. `ec2_sim_fleet.cpp` is the driver:

```sh
ec2_sim_fleet --scenario scenarios/fleet-100k.yaml --out result.json [--processes N]
```

It forks one process per cell and merges their results, so a
100,000-helm run is four processes of 25,000.

| Scenario | What it measures | Where it runs |
|---|---|---|
| `scenarios/ci-smoke.yaml` | a little of everything (VPC churn, usage, a fleet restart, a mass silence) on 400 servers in two processes | CI, every build: `ec2_scale_baseline` |
| `scenarios/fleet-100k.yaml` | 100,000 helms in four processes, 16,000 interfaces, 200 launches and terminations a second (Requirement 11.1) | by hand |
| `scenarios/autoscaling-vpc.yaml` | one 4,000-NIC VPC changing ten times a second (Requirement 11.3) | by hand |
| `scenarios/fleet-restart.yaml` | every helm reconnecting within 10 s (Requirement 11.3) | by hand |
| `scenarios/mass-silence.yaml` | a tenth of the helms silent for a minute (Requirement 11.3) | by hand |
| `scenarios/mass-silence-braked.yaml` | the same with the silence brake on (task 11, Requirement 8) | by hand |
| `scenarios/autoscaling-vpc-stream.yaml` | `autoscaling-vpc` with the VPC in stream mode (tasks 2-3) | by hand |
| `scenarios/fleet-restart-usage-stream.yaml` | `fleet-restart` with usage on the usage stream (task 10) | by hand |

Scenario keys switch the spec's new paths on: `vpc_mode: stream` (VPC
streams and outbox references), `usage_mode: stream` (the usage stream
and the inventory digest short-circuit) and `silence_brake: true`.

Time is simulated, so every count is a function of the scenario and its
seed; only `wall_s` and the placement latencies are wall-clock.

## The baseline (Requirement 11.3)

`baseline.json` holds each scenario's recorded numbers and thresholds;
`../tools/scale_compare.py` checks a result against it (its docstring has
the rules). A change that moves a number on purpose, such as a later task
of the spec making VPC changes cheaper, records the new numbers in the
same commit:

```sh
ec2_sim_fleet --scenario scenarios/ci-smoke.yaml --out /tmp/r.json
../tools/scale_compare.py --baseline baseline.json --result /tmp/r.json --update
```

The first baseline is the design on main before this spec's other tasks:
per-server signed frames, MACs and the ClientToken index in the catalog,
usage committed with every other report, placement by scanning every
server, and no brake on silence. The hand-run scenarios' results, on
that design and with the new modes, are in `results-baseline.md`.

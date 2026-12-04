# Implementation Plan — Split the Heaviest Translation Units

## Status: 0/8 tasks complete

**Last Updated**: December 4, 2026 (spec written).

## Overview

Measure every heavy TU cold, split the worst ones by stack instantiation,
pool only the TUs that still need it, and measure the serial tail again.

Reference material to read before starting:
- `.kiro/specs/heavy-translation-unit-split/design.md`.
- The top-level `CMakeLists.txt` comment above `JOB_POOLS heavy_tu=1`, with
  its per-TU RSS table.
- `cmd/chaos_node/run_node.hpp` and `run_node_*.cpp`: the extern-template
  split to copy.
- `tests/bench_rows/` and `tests/CMakeLists.txt`'s
  `kythira_wire_multi_raft_bench()`: a test split that kept one executable.

## Task Dependency Graph

```json
{
  "waves": [
    {"wave": 1, "tasks": [1], "description": "Cold inventory of every heavy TU; fixes the order of the rest"},
    {"wave": 2, "tasks": [2, 3, 4, 5], "description": "Independent splits, one PR each, worst first"},
    {"wave": 3, "tasks": [6], "description": "Slow-TU report in CI"},
    {"wave": 4, "tasks": [7, 8], "description": "Behaviour check and the after measurement"}
  ]
}
```

## Tasks

- [ ] 1. Cold inventory (Requirement 1)
  - Throwaway workflow on a scratch branch: cold builds of `main` with
    `ci_full_defconfig` on clang++-18 and g++-14 x64 (Folly), and g++-13 x64
    (stdexec) for RSS; Ninja, compiler launcher `none`, the memory sampler at
    5 s.
  - Join `.ninja_log` with sampler peaks; add `-ftime-trace` for every TU over
    60 s and list its dominant instantiations.
  - Record the table in `design.md`, replacing the candidate list, and
    re-order tasks 2-5 by cost.
  - _Requirements: 1.1, 1.2, 1.3_

- [ ] 2. Split `cmd/ca_cluster_node/main.cpp` (Requirement 3.1, 3.2, 4)
  - `run_ca_cluster_node.hpp` (declaration + `extern template`),
    `run_ca_cluster_node_impl.hpp` (body), `run_tls.cpp`, `run_plain.cpp`.
  - Stacks in an `OBJECT` library carrying `heavy_tu`; the exe target leaves
    the pool.
  - Re-measure both stack TUs and update the pool's RSS table.
  - _Requirements: 3.1, 3.2, 4.1, 4.2, 5.1_

- [ ] 3. Split the service daemons (Requirement 3.2, 3.3)
  - IAM first (`iam_node/main.cpp`, 468 s), then DynamoDB, Kinesis, KMS, HSM,
    SQS and ledger, in task 1's cost order. One PR per service.
  - For each, compare the daemon's and module's stack types; share the
    instantiation in a `services/<svc>/` library where they match, and say
    in this file where they do not.
  - _Requirements: 3.2, 3.3, 3.4, 4.1, 4.2, 5.1, 5.3_

- [ ] 4. Redis gateway (Requirement 3.3, 4)
  - Measure `run_cbor_*`, `run_json`, `redis_module_registrar`; share stacks
    between `redis_gateway_node` and `kythira_redis_module` where the types
    match; move cheap TUs (`config.cpp`, `main.cpp`, `iam_auth.cpp`) out of
    the pool.
  - _Requirements: 3.3, 4.1, 4.2_

- [ ] 5. Heavy test TUs (Requirement 3.5)
  - `three_way_http_transport_equivalence_test`: one transport per TU in the
    same executable.
  - DynamoDB cluster tests and `redis_gateway_integration_test`: if task 1
    shows they instantiate the same stack types, put the instantiation in a
    test support library (coordinate with
    `.kiro/specs/shared-raft-instantiations/` so it is done once).
  - ctest names unchanged.
  - _Requirements: 3.5, 4.1, 5.2_

- [ ] 6. Slow-TU report (Requirement 2.3)
  - `scripts/report-slow-tus.py`: misses from the sccache server log joined
    with `.ninja_log`; TUs over budget to the job summary; never fails.
  - Wire it into the `sccache statistics` step of each Build & Test leg.
  - _Requirements: 2.1, 2.3_

- [ ] 7. Behaviour check (Requirement 5)
  - Diff `--help` of every daemon touched against `main` before the first
    split; diff `ctest -N` the same way. Record both as unchanged here.
  - _Requirements: 5.1, 5.2_

- [ ] 8. After measurement (Requirement 6)
  - Re-run task 1's workflow on the same runner class. Report the serial
    tail and Build time for clang++-18 and g++-14 x64 here and in
    `doc/TODO.md`.
  - _Requirements: 6.1, 6.2_

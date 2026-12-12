# Implementation Plan — Split the Heaviest Translation Units

## Status: 1/8 tasks complete

**Last Updated**: December 12, 2026 (task 1, the inventory).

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

- [x] 1. Cold inventory (Requirement 1)
  - Throwaway workflow on a scratch branch: cold builds of `main` with
    `ci_full_defconfig` on clang++-18 and g++-14 x64 (Folly), and g++-13 x64
    (stdexec) for RSS; Ninja, compiler launcher `none`, the memory sampler at
    5 s.
  - Join `.ninja_log` with sampler peaks; add `-ftime-trace` for every TU over
    60 s and list its dominant instantiations.
  - Record the table in `design.md`, replacing the candidate list, and
    re-order tasks 2-5 by cost.
  - _Requirements: 1.1, 1.2, 1.3_
  - Done December 11, 2026: run 48850132762, table and findings in
    `design.md` ("Measured inventory"), full report in
    `inventory-2026-12-11.md`. Hosted runners instead of bit63, exact
    per-process RSS instead of the sampler. Link time is not measured (the
    run builds compile edges only); mold link time was measured by
    `.kiro/specs/mold-linker/`.
  - **Order of tasks 2-5 by measured cost:** 4 (Redis gateway: the most
    pooled clang time of any service, including the
    `EXCLUDE_FROM_ALL` snapshot variant's copies; see design.md finding 2), then 3 (service daemons
    and registrars, in the order IAM, DynamoDB, Kinesis, SNS, metal, SQS;
    KMS, HSM and ledger have no daemon TU over 60 s), then 5 (heavy tests, DynamoDB
    cluster tests first), then 2 (`ca_cluster_node/main.cpp`, now 111 s and
    under the g++-14 budget). Each stack's cost is
    mostly optimizer and code generation over everything it instantiates
    (design.md finding 1), so compiling a stack once for every target that
    uses it saves more than splitting one stack across files.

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
  - Compile `iam_auth.cpp`, `config.cpp` and `layer_capacity_docker.cpp`
    once for both targets (the inventory's only same-define duplicates);
    `redis_gateway_node_snapshot` keeps its own copies, since its defines
    differ.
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

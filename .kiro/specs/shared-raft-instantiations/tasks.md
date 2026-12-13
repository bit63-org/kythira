# Implementation Plan — Shared Raft Instantiations

## Status: 7/7 tasks complete

**Last Updated**: December 13, 2026 (tasks 5 and 6 done).

## Overview

Measure, pilot on 10 tests behind a go/no-go gate, then migrate the rest of
the tests, then production bundles.

Reference material to read before starting:
- `.kiro/specs/shared-raft-instantiations/design.md`.
- `include/raft/raft.hpp` (how `node<Types>` members are defined) and
  `include/raft/multi_raft_impl.hpp`.
- `src/grpc_transport_impl.cpp` and `cmd/chaos_node/run_node.hpp` for the
  explicit-instantiation pattern already in the tree.
- `tests/CMakeLists.txt`'s test helpers and `kythira_test_pch`.

## Task Dependency Graph

```json
{
  "waves": [
    {"wave": 1, "tasks": [1], "description": "Instantiation cost and bundle equivalence"},
    {"wave": 2, "tasks": [2], "description": "Pilot on 10 tests; go/no-go gate"},
    {"wave": 3, "tasks": [3, 4], "description": "Migrate node and multi_raft test bundles"},
    {"wave": 4, "tasks": [5], "description": "Production bundles, with heavy-translation-unit-split"},
    {"wave": 5, "tasks": [6, 7], "description": "Drift check, steering text and the after measurement"}
  ]
}
```

## Tasks

- [x] 1. Measure (Requirement 1.1, 1.2)
  - `-ftime-trace` over every test TU; per-TU and total time attributed to
    `node<...>` and `multi_raft<...>`.
  - Type-level bundle equivalence; choose the canonical sets for `node` and
    `multi_raft`. Record both in `design.md`.
  - _Requirements: 1.1, 1.2, 4.1_
  - Measurement half done December 11, 2026 with
    `heavy-translation-unit-split` task 1's inventory: about 7% of test
    compile time (lower bound) is `node<>`/`multi_raft<>`; the bundle
    counts are in `design.md`. Still to do: the type-level equivalence of
    the anonymous-namespace bundles (step 3) and the canonical sets.
  - Done December 12, 2026: 108 bundle definitions, 50 distinct; the
    canonical sets are in `design.md` ("Bundle equivalence"). The largest
    group, 15 tests' `test_raft_types` plus `chaos_raft_types`, is
    `sim_kv`. The comparison is by normalised text rather than the AST,
    which is equivalent here because the bundles name only qualified types
    (corrected in task 3: groups that name a TU-local type, such as each
    test's own `preset_peer_discovery`, are equal only once that type is
    shared too, which each migration checks).

- [x] 2. Pilot and gate (Requirement 1.3, 1.4)
  - `tests/support/raft_bundles.hpp` with the most common bundle only, its
    `extern template`, and `kythira_test_raft_instantiations` with one TU.
  - Move 10 tests that use it; cold compile before/after on clang++-18 and
    g++-14 x64. Stop here if under 25% on both, and record why.
  - _Requirements: 1.3, 1.4, 2.1, 3.1, 3.2_
  - Done December 12, 2026 (#1168). Gate PASSED on both compilers. Cold
    compile of the ten pilot test objects, user+sys CPU, base and pilot
    built one object at a time on the same hosted x64 runner (Folly
    backend, `-O3`):

    | Compiler | Before | After (tests) | Instantiation | Net cut |
    |---|---|---|---|---|
    | clang++-18 | 225 s | 70 s | 24 s | 58% |
    | g++-14 | 240 s | 84 s | 29 s | 53% |

    Per-test peak RSS also drops (g++-14 about 1.6 GiB to 1.0 GiB). The
    instantiation is paid once per build, so each further test that joins
    a bundle saves its whole `node<>` share.

- [x] 3. Migrate `node` test bundles (Requirement 2, 3)
  - Remaining canonical `node` bundles and the tests equivalent to them, a
    few PRs grouped by bundle. Tests with deliberate differences stay as they
    are.
  - _Requirements: 2.1, 2.3, 2.4, 3.1-3.4_
  - First group December 12, 2026: the other five `sim_kv` tests, and
    `sim_kv_discovery` (with the shared `preset_peer_discovery`) for the
    seven bootstrap and membership-change tests whose discovery class and
    bundle were identical (`instantiate_sim_kv_discovery.cpp`). Locally on
    clang++-18 (boost backend) the twelve went from 587 s of CPU to 186 s,
    the new instantiation's 57 s included. The chaos tests' identical
    `chaos_raft_types` stays: they compile with `FIU_ENABLE`, which turns
    on fault points inside `raft.hpp`, so their `node<>` is not the same
    code.
  - Second group December 12, 2026: `sim_kv_learner` (adds the no-op quorum
    manager) for four `learner_*` tests and `sim_kv_catch_up` (adds the
    static peer-to-peer replicator) for three `peer2peer_catch_up_*` tests,
    both derived from `sim_kv_discovery`; `peer2peer_catch_up_property_test`'s
    second bundle is `sim_kv_discovery` itself. Their discovery classes were
    variants of `preset_peer_discovery` (no peer-list constructor), but every
    one was default-constructed, where all variants return no peers, so the
    shared class behaves the same. Locally on clang++-18 (boost backend) the
    seven went from 405 s of CPU to 67 s plus 111 s for the two new
    instantiations (56% less). Left alone: `learner_promotion_capacity_test`
    (its own adjustable quorum manager) and
    `peer2peer_catch_up_membership_sync_property_test` (replicator and quorum
    manager together, a bundle used once).

- [x] 4. Migrate `multi_raft` test bundles (Requirement 2.2, 3)
  - `tests/support/multi_raft_bundles.hpp`, the instantiations, and the
    tests (including `services/*/tests` where the host types match).
  - _Requirements: 2.2, 2.3, 2.4, 3.1-3.4_
  - First group December 12, 2026: `fabric_kv` (the in-process test
    fabric bundle, word for word the `host_types` of thirteen tests) and
    `fabric_kv_host`. Only the per-group `node<group_scoped_types<...>>`
    is instantiated once (`instantiate_fabric_kv.cpp`); `multi_raft<>`
    itself cannot be explicitly instantiated for this bundle, because its
    transaction and timestamp-oracle members are unconstrained and do not
    compile with the plain test state machine (explicit instantiation
    compiles every member, implicit instantiation only the used ones).
    Constraining those members with `requires` clauses would let the whole
    class be shared; that belongs with task 5's production bundles. Locally
    on clang++-18 (boost backend) the thirteen went from 767 s of CPU to
    302 s plus 47 s for the instantiation (55% less).
  - Second group December 12, 2026: `fabric_redis_kv` (`fabric_kv` with
    the Redis key-value state machine) for six Redis gateway tests
    (`redis_pubsub`, `acl_replicated`, `catalog`, `blocking`,
    `layer_migration`, `cluster_mode`), in
    `services/redis/tests/support/redis_raft_bundles.hpp`. Here the
    gateway itself, `redis_gateway<fabric_redis_kv_host, console_logger,
    noop_metrics>`, explicitly instantiates cleanly, so
    `kythira_redis_test_raft_instantiations` holds it with the group
    `node<>` and the Redis catalog group's `node<>`. Locally on clang++-18
    (boost backend) the six went from 814 s of CPU to 419 s plus 132 s for
    the instantiation (32% less; the rest is each test's own gateway
    calls and fixtures). The five "transactional" definitions are not one
    bundle after all: their `state_machine_type` is a TU-local `txn_sm`
    alias over different state machines (two core tests over the test KV
    machine and a bank machine, three Redis tests over the MVCC machine).
  - Third group December 13, 2026: the "snapshot-variant" Redis group of
    four was likewise three bundles' worth of one alias, `txn_sm_type`.
    Three tests (`redis_gateway_txn`, `keyspace_migration`, `layer_paths`)
    share `fabric_redis_txn` (the transactional state machine over the
    Redis key-value one) with its group `node<>` and gateway in
    `instantiate_fabric_redis_txn.cpp`; each test keeps a `static_assert`
    that its own `txn_sm_type` is the bundle's. `redis_gateway_snapshot`
    uses the multi-version variant and stays. Locally on clang++-18 the
    three went from 412 s of CPU to 194 s plus 111 s for the instantiation
    (26% less).
  - Done: every group of three or more equivalent definitions now shares
    one instantiation (13 fabric, 6 + 3 Redis gateway). What is left are
    pairs and single-use bundles, where an instantiation library saves
    nothing; the three Redis MVCC transaction tests are a group of three
    but over a small state machine, so they are left for the drift check
    (task 6) to revisit.

- [x] 5. Production bundles (Requirement 4)
  - Bundles used by two or more TUs under `cmd/`, `src/`, `services/*/cmd`;
    one explicit instantiation each. Coordinate with
    `heavy-translation-unit-split` task 3.
  - Check `multi_raft_bench` rows against `main` (Requirement 5.2).
  - _Requirements: 4.1, 4.2, 4.3, 5.2_
  - Done December 13, 2026. Survey of every production header that
    instantiates `multi_raft<>` (`cmd/`, `services/*/cmd/`) and the TUs
    that include it: after `heavy-translation-unit-split` task 3 (#1159 to
    #1164) the IAM, Kinesis, SNS, metal, SQS and Redis module stacks are
    each compiled once, Redis's serving, catalog and membership stacks and
    `chaos_node`'s `run_node` are one explicit instantiation per TU
    already, `multi_raft_node`'s six `run_*` TUs are six different
    transports, and the DynamoDB, ledger and S3 daemons use a JSON wire
    where their modules use CBOR, so their two TUs hold different bundles.
    One duplicate was left: `hsm_node`'s `main.cpp` and the HSM registrar
    both instantiated `hsm_module<kythira_node_host>`. It now follows the
    task 3 pattern (`hsm_module_factory.hpp`, `make_hsm_module()` in
    `hsm_module_kythira_node.cpp`, OBJECT library
    `kythira_hsm_module_stack` in the heavy_tu pool, linked by
    `kythira_hsm_module` and `hsm_node`). Local clang++-18: main 285 s to
    103 s, registrar 283 s to 22 s, plus 270 s once for the stack (568 s to
    395 s, and two pooled TUs become one). The HSM daemon needs RocksDB, so
    this affects RocksDB builds only. No core header changed, so the
    `multi_raft_bench` check (Requirement 5.2) has nothing to compare.

- [x] 6. Drift check and steering (Requirement 6)
  - `scripts/check_duplicate_raft_bundles.py` as a warning in
    `static-analysis`; a paragraph in
    `.kiro/steering/test-execution-standards.md`.
  - _Requirements: 6.1, 6.2_
  - Done December 13, 2026. `scripts/check_duplicate_raft_bundles.py`
    compares every bundle under `tests/` and `services/*/tests/` with the
    canonical ones by member map (base classes merged, file-level aliases
    substituted, `kythira::`/`kythira::testing::` qualifiers dropped;
    bundles with a preprocessor choice inside are skipped) and prints a
    `::warning` annotation per copy, exit 0. It runs in the `kconfig-check`
    job beside `check_module_boundaries.py`, after its fixture tests
    (`scripts/tests/test_check_duplicate_raft_bundles.py`), rather than in
    the clang-tidy `static-analysis` job, because it needs no build. On
    the tree it finds nothing; `chaos_raft_types` is textually `sim_kv` but
    built with `FIU_ENABLE`, so it carries the
    `// raft-bundle-check: allow` marker. Steering: "Raft Type Bundles"
    in `.kiro/steering/test-execution-standards.md`.

- [x] 7. After measurement
  - Cold build summed test-TU compile time, clang++-18 and g++-14 x64,
    against task 1's baseline. Record here and in `doc/TODO.md`.
  - _Requirements: 1.1_
  - Result (December 13, 2026, scratch workflow run 49057768107): the
    51 migrated test objects (42 core, 9 Redis) compiled one at a time
    on the same runner from the pre-pilot tree (`1645ed03~1`) and from
    main after task 4 (`af16d833`), Folly backend, `-O3`, user + system
    CPU seconds. "After" includes all seven shared instantiation
    objects, each compiled once.

    | Compiler | Before | After: tests | After: instantiations | After: total | Saved |
    |---|---|---|---|---|---|
    | clang++-18 | 3,209 s | 1,493 s | 459 s | 1,952 s | 39% |
    | g++-14 | 2,375 s | 1,204 s | 387 s | 1,591 s | 33% |

    The core 42 tests save more than the Redis 9: their bundles are
    the whole cost of the TU, while each Redis test still compiles its
    own Beast client and fixtures (Redis tests: clang 1,418 s to
    775 s before the 274 s of Redis instantiations). Peak test-TU RSS
    fell too (clang 1.76 to 1.64 GiB, g++-14 4.36 to 3.60 GiB). The
    HSM module stack (task 5) is measured separately: 568 s to 395 s
    on clang locally, RocksDB builds only.

# Implementation Plan — Shared Raft Instantiations

## Status: 0/7 tasks complete

**Last Updated**: December 12, 2026 (task 1 measurement half).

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
    (the ones that name a TU-local type are counted as distinct).

- [ ] 2. Pilot and gate (Requirement 1.3, 1.4)
  - `tests/support/raft_bundles.hpp` with the most common bundle only, its
    `extern template`, and `kythira_test_raft_instantiations` with one TU.
  - Move 10 tests that use it; cold compile before/after on clang++-18 and
    g++-14 x64. Stop here if under 25% on both, and record why.
  - _Requirements: 1.3, 1.4, 2.1, 3.1, 3.2_

- [ ] 3. Migrate `node` test bundles (Requirement 2, 3)
  - Remaining canonical `node` bundles and the tests equivalent to them, a
    few PRs grouped by bundle. Tests with deliberate differences stay as they
    are.
  - _Requirements: 2.1, 2.3, 2.4, 3.1-3.4_

- [ ] 4. Migrate `multi_raft` test bundles (Requirement 2.2, 3)
  - `tests/support/multi_raft_bundles.hpp`, the instantiations, and the
    tests (including `services/*/tests` where the host types match).
  - _Requirements: 2.2, 2.3, 2.4, 3.1-3.4_

- [ ] 5. Production bundles (Requirement 4)
  - Bundles used by two or more TUs under `cmd/`, `src/`, `services/*/cmd`;
    one explicit instantiation each. Coordinate with
    `heavy-translation-unit-split` task 3.
  - Check `multi_raft_bench` rows against `main` (Requirement 5.2).
  - _Requirements: 4.1, 4.2, 4.3, 5.2_

- [ ] 6. Drift check and steering (Requirement 6)
  - `scripts/check_duplicate_raft_bundles.py` as a warning in
    `static-analysis`; a paragraph in
    `.kiro/steering/test-execution-standards.md`.
  - _Requirements: 6.1, 6.2_

- [ ] 7. After measurement
  - Cold build summed test-TU compile time, clang++-18 and g++-14 x64,
    against task 1's baseline. Record here and in `doc/TODO.md`.
  - _Requirements: 1.1_

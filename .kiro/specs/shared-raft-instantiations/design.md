# Design Document — Shared Raft Instantiations

## Overview

Move duplicated test bundles into two shared headers, give each canonical
bundle one explicit instantiation in a small static library, and declare
those instantiations `extern template` in the headers. Then do the same for
production bundles used by more than one TU. A pilot on 10 tests decides
whether the rest is worth doing.

## Component 0: Measurement and pilot (Requirement 1)

1. Configure `ci_full_defconfig` with clang++-18, Folly, Release, and compile
   every test TU with `-ftime-trace -ftime-trace-granularity=500`.
2. A script sums, per TU, `InstantiateClass` and `InstantiateFunction`
   events whose detail starts with `kythira::node<` or `kythira::multi_raft<`
   (instantiation), and the `OptFunction` / `CodeGen Function` events for
   functions whose mangled name contains those templates (backend). Output: a
   per-TU table and the total.
3. Bundle equivalence by type, not text: dump each bundle's member aliases
   with `clang -Xclang -ast-dump=json -ast-dump-filter=<bundle>` and compare
   the resolved type of every alias. Bundles whose resolved members all match
   are equivalent.
4. Pilot: the 10 tests sharing the most common bundle (15 files share one
   today). Before/after cold compile summed over those 10, on clang++-18 and
   g++-14 x64. Gate in Requirement 1.4.

### Measured cost (task 1, first half, December 11, 2026)

From the cold translation-unit inventory of
`.kiro/specs/heavy-translation-unit-split/` (run 48850132762, `712f9fe`,
clang++-18, Folly; method in that spec's `design.md`, full tables in its
`inventory-2026-12-11.md`). Steps 1 and 2 above, with two differences:
granularity 200 us instead of 500, and time is the **union** of the matching
events' intervals per TU, so nested events are not counted twice. The
optimizer's per-function events are matched by mangled name; machine code
generation has no per-function events in clang 18's trace and is not
attributed, so these are lower bounds.

| TUs | Summed compile | `node<>` | `multi_raft<>` |
|---|---|---|---|
| test TUs (under `tests/` and `services/*/tests/`) | 555 min | 28 min | 12 min |
| non-test | 188 min | 9 min | 6 min |

So the attributable Raft instantiation is about 7% of test compile time on
clang. Individual tests run higher: `raft_batched_durable_writes_test` 31%,
`cmd/chaos_node/run_node_prometheus.cpp` 23%, `ca_cluster_node/main.cpp`
18%, `kythira_node_host_test` 23% (both templates). In the heaviest TUs most of
the time is the optimizer and code generation over the whole stack, the
Beast transport's Asio operations included, rather than any one template
(heavy-translation-unit-split design.md, finding 1).

Most common bundles, by the number of TUs instantiating `node<>` with them:

| TUs | Bundle (as clang names it) |
|---|---|
| 47 | `group_scoped_types<(anonymous namespace)::host_types, unsigned long, multi_group_network_server<testing::fabric_server>>` (the `multi_raft` fabric tests) |
| 24 | `(anonymous namespace)::test_types` |
| 18 | `(anonymous namespace)::test_raft_types` |
| 10 | `kythira::chaos::chaos_raft_types` |
| 8 | IAM's `group_scoped_types<iam::iam_host_types<boost_beast_client<...cbor...>>...>` (2 tests, 6 production) |
| 6 | DynamoDB's gateway `host_types` over Beast/JSON (5 tests) |
| 6 | `kythira::test::membership::test_types` |
| 6 | `redis_catalog::group_types<..., fabric_client, fabric_server, memory_persistence_engine<...>>` |

The anonymous-namespace bundles are distinct types in each TU, so whether
they are *equivalent* still needs step 3's AST comparison (the second half
of task 1). Two bundles are already shared by name and need no header move:
`chaos::chaos_raft_types` (10 tests) and `test::membership::test_types`
(6), which makes them the cheapest pilot candidates.

What this means for the gate (Requirement 1.4): a 25% saving on the 10
pilot tests needs pilot tests whose Raft share is high. The suite average
(about 7%, lower bound) is well under that, so the pilot should pick from
the simulator-driven raft tests (`test_types`, `test_raft_types`,
`chaos_raft_types`), whose share is highest, and the gate will decide.

### Bundle equivalence (task 1, second half, December 12, 2026)

Every struct in `tests/` and `services/*/tests/` that defines both
`append_entries_request_type` and `state_machine_type` (a Raft bundle) was
compared by its normalised text (comments and whitespace dropped, struct
name ignored). A bundle whose members name only qualified types
(`kythira::...`, `std::...`) and nested aliases is the same type wherever
it is written, so equal text means equal instantiations. A bundle that
names a TU-local type is equal to another only if that type is too; the
text comparison does not see this, so it was checked by hand for each
group a task migrates (corrected in task 3: the 8, 4 and 3 groups below
name each test's own `preset_peer_discovery`, and the fabric groups each
test's `using kythira::testing::fabric_client`).

108 bundle definitions reduce to 50 distinct ones. The largest groups:

| Definitions | Bundle | Where |
|---|---|---|
| 16 | simulator network, JSON-RPC, memory persistence, test KV state machine | 15 tests' `test_raft_types` and `tests/chaos/chaos_test_types.hpp`'s `chaos_raft_types` |
| 13 | the multi_raft fabric `host_types` (`fabric_client` is `kythira::testing::fabric_client` in each) | `multi_raft_*`, `leader_transfer_test`, `admin_entry_unit_test`, `elastic_capacity_fabric_test` and others |
| 8 | as the first, plus a TU-local `preset_peer_discovery` and the cluster-join types | `bootstrap_*`, `membership_change_*`, `raft_safe_server_addition_test`, `raft_snapshot_boundary_replication_test`, `peer2peer_catch_up_property_test` |
| 6 | Redis gateway `host_types` | `redis_acl_replicated`, `blocking`, `catalog`, `cluster_mode`, `layer_migration`, `pubsub` tests |
| 5 | transactional multi_raft `host_types` | `multi_raft_txn_*` |
| 5 | Redis gateway `host_types` (snapshot variant) | `redis_differential_replay`, `gateway_snapshot`, `gateway_txn`, `keyspace_migration`, `layer_paths` |
| 4 | learner test bundle | `learner_*` |
| 3 | peer-to-peer catch-up bundle | `peer2peer_catch_up_*` |

The other 42 are used once or twice: CoAP variants (each pins its own
transport), the object-store and khold clusters, and single-test bundles.

Canonical sets, in order:
- `node`: `sim_kv` (the first row, 16 definitions plus the chaos tests'
  shared name), then the membership bundle (8), learner (4), catch-up (3).
- `multi_raft`: the fabric `host_types` (13), then the two Redis gateway
  bundles (6 and 5) and the transactional one (5).

The pilot (task 2) uses `sim_kv`.

## Component 1: Bundle headers (Requirement 2)

```cpp
// tests/support/raft_bundles.hpp
namespace kythira::test_bundles {

/// Simulator network, JSON-RPC serializer, in-memory persistence, console
/// logger, no-op metrics, test key-value state machine. Suits most raft unit
/// and property tests that drive a cluster through network_simulator.
struct sim_kv {
    using future_type = kythira::future_default<std::vector<std::byte>>;
    // ... the members the 15 identical test structs define today
};

} // namespace kythira::test_bundles

#include "raft_bundles_extern.hpp"   // extern template declarations
```

A test changes from a 40-line local struct to
`using test_raft_types = kythira::test_bundles::sim_kv;`, which keeps every
other line of the test the same (Requirement 2.4).

## Component 2: The instantiation library (Requirement 3)

```cpp
// tests/support/raft_bundles_extern.hpp
extern template class kythira::node<kythira::test_bundles::sim_kv>;

// tests/support/instantiate_sim_kv.cpp
#include <raft/raft.hpp>
#include "raft_bundles.hpp"
template class kythira::node<kythira::test_bundles::sim_kv>;
```

```cmake
add_library(kythira_test_raft_instantiations STATIC
    support/instantiate_sim_kv.cpp ...)
target_link_libraries(kythira_test_raft_instantiations PUBLIC kythira_test_pch)
```

`add_network_test()` and the other helpers link it, so a test gets it by
default. One `.cpp` per bundle keeps the instantiations parallel and each
under the `heavy-translation-unit-split` budget.

### What `extern template` does and does not skip

- It suppresses generation of out-of-class member definitions in the
  including TU. `node<Types>`'s members are all defined out of class in
  `raft.hpp` (`template<raft_types Types> auto node<Types>::...`), so this
  covers almost all of it.
- It does not stop instantiation of members defined in the class body, which
  are implicitly inline; compilers may still generate them for inlining.
  Component 0's numbers show whether those matter. Requirement 5.3 leaves the
  hot ones inline on purpose.
- C++20 explicit instantiation definitions skip members whose `requires`
  clause is not satisfied. Members that fail some other way (a body that
  does not compile for a bundle) need a `requires` clause added
  (Requirement 3.3).
- Lambdas and coroutine frames inside members are generated with the member,
  in the instantiation TU, which is the point.

### Backend and Kconfig

The bundles name `future_default`, which resolves to the selected backend.
The library is built inside `tests/` with the same flags and definitions as
the tests that link it, so every backend variant (Folly, stdexec, boost)
gets its own instantiations with no ODR mismatch. Bundles that need an
optional dependency sit under the same `#if` and CMake `if()` as the tests
that use them today.

### Precompiled header

The library links `kythira_test_pch` and uses `REUSE_FROM` like the tests,
so its flags match theirs exactly.

## Component 3: Production bundles (Requirement 4)

Same pattern under `src/` (for core bundles such as the ones `cmd/kythira_node`
and `cmd/multi_raft_node` share) or under `services/<svc>/` for a service
stack shared by the daemon and module. Each bundle's header gets the `extern
template`; one `.cpp` per bundle holds the definition. Coordinated with
`heavy-translation-unit-split` task 3 so each stack has one owner.

## Component 4: Drift check (Requirement 6)

`scripts/check_duplicate_raft_bundles.py` normalises every
`struct *types {...}` in `tests/` and `services/*/tests/` the same way as the
introduction's comparison and warns if one matches a canonical bundle. It
runs in `static-analysis` as a warning annotation.

## Correctness Properties

1. `ctest -N` lists the same names before and after each migration PR.
2. Every migrated test passes on every leg that ran it before.
3. `multi_raft_bench` rows within noise of `main` (Requirement 5.2).

## Testing Strategy

The migration is mechanical; the test suite is the test. The pilot's
before/after compile numbers are recorded in `tasks.md`.

## Risks

- **Savings smaller than hoped**, because the expensive part is Asio/Beast
  (which this spec does not touch) or because inline members dominate.
  The pilot gate (Requirement 1.4) stops the work early.
- **A test that only looked equivalent.** Type-level comparison
  (Component 0 step 3), not text, decides equivalence.
- **Slower test binaries** from lost inlining across the library boundary.
  Tests are not performance-sensitive except the benchmarks, which
  Requirement 5.2 checks.

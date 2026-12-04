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

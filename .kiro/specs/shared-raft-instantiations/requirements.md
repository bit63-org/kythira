# Requirements Document — Shared Raft Instantiations

## Introduction

This spec compiles the common `kythira::node<Types>` and
`kythira::multi_raft<Types, Key, GroupId>` instantiations once, in a few
library TUs, instead of once in every test and binary that uses them.

It is one of the three levers the precompiled-header analysis of December 4,
2026 named (thread "Assess precompiled headers for Kythira"). That analysis
timed 15 representative TUs with clang's `-ftime-trace` (clang++-18, -O3,
Folly) and found:

- 70% of compile time is the backend (optimisation and code generation) and
  most of the rest is template instantiation. Header parsing is 14%.
- After Boost.Asio/Beast composed operations, the largest instantiation
  costs are `kythira::node<...>` and `multi_raft<...>`, which every test
  instantiates for itself. A raft unit test such as
  `raft_node_unit_test.cpp` takes 79 s, of which 56 s is backend, almost all
  of it generating `node<test_raft_types>` code that dozens of other test
  binaries generate again.

### Why tests re-instantiate

`include/raft/raft.hpp` (11,380 lines) defines `node<Types>` and every member
out of class in the header, and `include/raft/multi_raft_impl.hpp` (5,207
lines) does the same for `multi_raft`. Each TU that names a `node<X>` and
calls its members generates all of that code for `X`, at -O3, and the linker
then throws the duplicates away.

The types bundles themselves are almost all test-local. In `tests/`:

- 64 `.cpp` files instantiate `node<...>`; 47 of them define their own
  simulator-network bundle (a `struct test_raft_types` or `struct test_types`
  in an anonymous namespace, with `simulator_network_client`,
  `json_rpc_serializer`, `console_logger`, `noop_metrics` and a test state
  machine).
- Comparing those 47 struct bodies after stripping comments and whitespace:
  15 files define the **same** bundle, 6 more share a second one, 4 a third,
  3 a fourth and 2 each a fifth and sixth. About 35 of 47 collapse into six
  bundles.
- 41 `.cpp` files across `tests/` and `services/` instantiate
  `multi_raft<...>`; 37 occurrences name a test-local `host_types`.

A type in an anonymous namespace cannot be named from another TU, so it
cannot be explicitly instantiated once and shared. The bundles have to move
to a shared header first.

### Precedent in this tree

- `src/grpc_transport_impl.cpp` has `template class
  grpc_client<grpc_kythira_transport_types>;` and its server twin.
- `cmd/chaos_node/run_node.hpp` declares `extern template` for each bundle's
  `run_node`, with the definitions in `run_node_*.cpp`.

## Glossary

- **bundle**: a struct satisfying `raft_types` (for `node`) or the host types
  `multi_raft` takes.
- **canonical bundle**: a bundle defined once in a shared header and used by
  many TUs.
- **explicit instantiation definition**: `template class node<B>;` in one
  `.cpp`. Generates every member whose constraints are satisfied.
- **explicit instantiation declaration**: `extern template class node<B>;` in
  the header. Tells every other TU not to generate the out-of-class members.

## Requirements

### Requirement 1: Measure the instantiation cost first

**User Story:** As the maintainer, I want to know how much of the test build
is `node` and `multi_raft` instantiation before restructuring 100 test files.

#### Acceptance Criteria

1. Every test TU in a `ci_full_defconfig` build SHALL be compiled once with
   clang++-18 `-ftime-trace`, and the summed time attributed to
   `kythira::node<...>`, `kythira::multi_raft<...>` and their member
   functions (instantiation plus the backend time of the functions they
   generate) SHALL be recorded, per TU and in total.
2. The bundle-equivalence comparison above SHALL be redone precisely (by
   type, not text), and the canonical bundle set chosen from it.
3. A pilot SHALL move 10 raft unit and property tests that share the most
   common bundle onto a canonical bundle with a shared instantiation, and
   record their summed cold compile time before and after on clang++-18 and
   g++-14.
4. If the pilot saves less than 25% of those 10 TUs' summed compile time on
   both compilers, the spec SHALL stop after the pilot and record why.

### Requirement 2: Canonical test bundles

**User Story:** As a test author, I want a small set of ready-made bundles
so I pick one instead of copying a 40-line struct.

#### Acceptance Criteria

1. `tests/support/raft_bundles.hpp` SHALL define the canonical `node`
   bundles chosen in Requirement 1.2, in a named namespace, each with a
   comment saying which tests it suits.
2. `tests/support/multi_raft_bundles.hpp` SHALL do the same for the common
   `multi_raft` host types.
3. A test whose bundle is equivalent to a canonical one SHALL use the
   canonical one. A test whose bundle differs on purpose (a custom state
   machine, a fault-injecting network, a different serializer) SHALL keep its
   own, and nothing about it changes.
4. Moving a test to a canonical bundle SHALL NOT change what it tests: same
   cases, same assertions, same ctest name.

### Requirement 3: Instantiate once

**User Story:** As the maintainer, I want each canonical bundle's `node` and
`multi_raft` code generated in one TU.

#### Acceptance Criteria

1. A static library `kythira_test_raft_instantiations` SHALL hold one `.cpp`
   per canonical bundle with its explicit instantiation definition.
2. The bundle headers SHALL carry the matching `extern template`
   declarations, so including the header is enough to use the shared copy.
3. Members that do not compile for a bundle (an unsatisfied constraint that
   is not expressed as a `requires` clause) SHALL be fixed by adding the
   constraint, not by dropping the bundle.
4. The library SHALL be built per future backend exactly like the tests that
   link it, and gated by the same Kconfig conditions.

### Requirement 4: Production bundles

**User Story:** As the maintainer, I want the same saving for binaries that
share a bundle.

#### Acceptance Criteria

1. The inventory of Requirement 1 SHALL also list `node` and `multi_raft`
   bundles used by more than one TU under `cmd/`, `src/` and
   `services/*/cmd`.
2. A production bundle used by two or more TUs SHALL get an explicit
   instantiation in a library under `src/` (or the owning service), with the
   `extern template` beside the bundle's definition.
3. This SHALL be coordinated with `.kiro/specs/heavy-translation-unit-split/`
   Requirement 3.3, so a stack shared by a daemon and its module is
   instantiated in one place, not two.

### Requirement 5: No behaviour or performance change

**User Story:** As a user, I want the binaries to behave and perform the
same.

#### Acceptance Criteria

1. Every test SHALL pass on every leg that runs it today.
2. The `multi_raft_bench` throughput rows SHALL stay within run-to-run noise
   of `main`, since a member that was inlined into its caller may now be an
   out-of-line call.
3. Members defined in the class body (implicitly inline) are not covered by
   `extern template`; the design SHALL say which hot members those are and
   leave them.

### Requirement 6: Keep it from drifting back

**User Story:** As the maintainer, I want new tests to use the shared
bundles by default.

#### Acceptance Criteria

1. `.kiro/steering/test-execution-standards.md` SHALL tell test authors to
   start from a canonical bundle.
2. A check in `static-analysis` SHALL warn (not fail) when a new test file
   defines a bundle textually identical to a canonical one.

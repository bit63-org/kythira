# Requirements Document — Optimisation Level for Test Executables

## Introduction

This spec lets CI compile test executables at a lower optimisation level
than the binaries Kythira ships, if measurement shows it pays. It is one of
the three levers the precompiled-header analysis of December 4, 2026 named
(thread "Assess precompiled headers for Kythira").

### Why

The `Build & Test` legs configure `-DCMAKE_BUILD_TYPE=Release`, so every
translation unit, test or not, compiles with CMake's Release flags,
`-O3 -DNDEBUG`. The analysis timed 15 representative TUs with clang's
`-ftime-trace` (clang++-18, Folly) and found **70% of compile time in the
backend** (optimisation and code generation), against 14% for header
parsing. Raft unit tests are typical: `raft_node_unit_test.cpp` 79 s total,
56 s backend; `raft_batched_durable_writes_test.cpp` 148 s, 121 s backend.

Test TUs are most of the build. A `ci_full_defconfig` build has 1,068
compile edges; about 1,000 `.cpp` files in the tree are tests. On `main` run
47291160500 the sccache misses were mostly test TUs under `services/*/tests`
and `tests/` (130 misses on clang++-18 x64 at 58 s each).

-O3's extra passes (aggressive inlining, loop vectorisation and unrolling)
buy little for test code, which is dominated by setup, simulated networks
and assertions, and whose run time on CI is 16-17 minutes per leg against
56-149 minutes of build.

### What must not change

- **NDEBUG.** The top-level `CMakeLists.txt` comment above
  `CMAKE_MAP_IMPORTED_CONFIG_RELWITHDEBINFO` records that Folly and Proxygen
  change class layout with NDEBUG, and that a mismatch silently corrupted
  every Proxygen session once. Test TUs must keep `-DNDEBUG` and keep linking
  the Release imported configuration.
- **Shipped binaries.** Everything under `src/`, `cmd/`, `services/*/src`
  and `services/*/cmd` keeps today's flags. Only test targets change.
- **The GCC 13 stdexec workaround.** `-fno-strict-aliasing` on
  `network_simulator` for GCC (a GCC 13 -O2/-O3 miscompile of
  `exec::any_sender`; -O1 is unaffected) stays as it is.

### Existing evidence that tests tolerate less optimisation

The `Coverage (clang++-18)` leg configures `ci_full_defconfig` as `Debug`
(no optimisation, plus coverage instrumentation) and runs the suite with
ctest. So the tests do not depend on -O3 to pass, though run time and
timing-sensitive tests still have to be checked at the levels this spec
considers.

## Glossary

- **test target**: an executable or library defined under `tests/` or
  `services/*/tests/`, including the shared test PCH target
  `kythira_test_pch`, and nothing else.
- **test optimisation level**: the `-O` flag test targets compile with.
  Today `-O3` (inherited from Release).
- **cold build**: a build with the compiler cache disabled.

## Requirements

### Requirement 1: Measure before changing CI

**User Story:** As the maintainer, I want the build-time saving and the
test-time cost of each level measured on this tree before CI changes.

#### Acceptance Criteria

1. A throwaway workflow SHALL run cold builds of the same commit on
   clang++-18 x64 and g++-14 x64 (bit63 runners, Folly, `ci_full_defconfig`)
   with test targets at `-O3` (today), `-O2` and `-O1`.
2. For each it SHALL record summed compile time of test TUs, summed compile
   time of non-test TUs (which must not change), total Build step time,
   Test step time, and the size of the build tree.
3. Each configuration's test suite SHALL be run three times, and every test
   that fails or needs a retry in any run SHALL be listed with the level.
4. The results SHALL be recorded in `design.md`.
5. CI SHALL adopt a lower level only if, on both compilers, it cuts summed
   test-TU compile time by at least 25% and lengthens the Test step by no more
   than 20%, with no test failing at that level that passes at `-O3`
   (after Requirement 4's investigation).

### Requirement 2: A knob scoped to test targets

**User Story:** As the maintainer, I want one cache variable that sets the
test optimisation level and touches nothing that ships.

#### Acceptance Criteria

1. A cache variable `KYTHIRA_TEST_OPTIMIZATION` SHALL accept `default`,
   `O2` and `O1`. `default` SHALL leave every flag exactly as today.
2. It SHALL apply to every test target in `tests/` and in each
   `services/*/tests/` directory, through one function in
   `cmake/kythira_test_helpers.cmake` that each test directory calls, the
   way `kythira_scale_test_timeouts()` is called today.
3. It SHALL apply only under `CMAKE_BUILD_TYPE=Release` and SHALL keep
   `-DNDEBUG`. Debug, coverage and sanitizer builds SHALL be unaffected.
4. It SHALL NOT change the flags of any target outside the test directories.
   A configure-time check SHALL fail if a non-test target picks it up.
5. `-O0` SHALL NOT be offered: the coverage leg already builds the suite
   unoptimised, and `-O0` drops the `__OPTIMIZE__` macro that some
   dependency headers branch on, so it would test different header code
   from what ships.

### Requirement 3: Precompiled header and cache compatibility

**User Story:** As the maintainer, I want the shared test PCH and the
sccache keys to keep working.

#### Acceptance Criteria

1. `kythira_test_pch` and every target that uses it through `REUSE_FROM`
   (in `tests/` and `services/kinesis/tests/`) SHALL compile with the same
   test optimisation level.
2. Switching the level SHALL be a single commit on `main`, so each leg's
   sccache rewarms once. The design SHALL state the expected one-off cold
   build per leg.

### Requirement 4: Tests that fail only at a lower level

**User Story:** As the maintainer, I want a test that fails only at -O1 or
-O2 treated as a finding, not pinned away.

#### Acceptance Criteria

1. Each such test SHALL be investigated. A race or undefined behaviour that
   -O3 happened to hide SHALL be fixed as a bug.
2. A test that genuinely needs speed (a property test with a fixed
   iteration budget, a benchmark) MAY opt back to the Release flags with a
   target property `KYTHIRA_TEST_KEEP_RELEASE_OPT`, with a comment saying
   why.
3. Tests labelled `performance` or `benchmark` SHALL keep the Release flags
   by default, because their numbers are compared with release builds.

### Requirement 5: CI adoption and documentation

**User Story:** As the maintainer, I want CI and the docs to reflect the
choice.

#### Acceptance Criteria

1. If Requirement 1.5 is met, the `Build & Test`, `no-folly`,
   `config-variants` and `future-backend-compat` jobs SHALL pass the chosen
   level, and `scripts/check-build-config.py` SHALL assert it.
2. The nightly and release workflows that publish binaries SHALL NOT pass
   it (nothing they ship is a test target, but the check makes it explicit).
3. `doc/ci_build_cache.md` or the build documentation SHALL describe the
   knob, the measurement, and how to reproduce a CI test failure locally at
   the same level.
4. If Requirement 1.5 is not met, the knob SHALL still land with `default`,
   for local use, and the spec SHALL close with the measurement recorded.

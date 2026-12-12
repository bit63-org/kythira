# Design Document — Optimisation Level for Test Executables

## Overview

A directory-scoped override of `CMAKE_CXX_FLAGS_RELEASE`, applied by one
helper that each test directory calls, behind a cache variable whose default
changes nothing. A throwaway measurement decides whether CI turns it on.

## Component 0: Measurement (Requirement 1)

A scratch-branch workflow, `test-opt-measure.yml`, with a matrix of
`{clang++-18, g++-14} x {default, O2, O1}` on bit63 x64 runners:

1. Configure exactly as `Build & Test` does, plus
   `-DKYTHIRA_TEST_OPTIMIZATION=<level>` and
   `-DKYTHIRA_COMPILER_LAUNCHER=none` (cold).
2. Build; keep `.ninja_log`. A script splits compile edges into test TUs
   (object paths under `tests/` or `services/*/tests/`) and the rest, and
   sums each.
3. Run the `Test` step's ctest command three times; collect JUnit and the
   retry log.
4. Upload a summary artifact; the results go in the table below.

Six cold builds of about 1-2.5 hours each on bit63 runners, run one at a time
to stay within the one-active rule's spirit and the runner pool. No cloud
spend.

| Compiler | Level | Test-TU compile (sum) | Other compile (sum) | Build | Test | Failures/retries |
|---|---|---|---|---|---|---|
| clang++-18 | O3 (today) | 512 min CPU | unchanged | - | - | - |
| clang++-18 | O2 | 502 min (-1.8%) | unchanged | - | - | - |
| clang++-18 | O1 | 456 min (-10.9%) | unchanged | - | - | - |
| g++-14 | O3 (today) | 592 min CPU | unchanged | - | - | - |
| g++-14 | O2 | 553 min (-6.6%) | unchanged | - | - | - |
| g++-14 | O1 | 409 min (-30.9%) | unchanged | - | - | - |

### Measured result (task 2, December 12, 2026)

Measured on GitHub-hosted x64 runners instead of bit63, by the compile half
only, in run 48987968488 on the scratch branch
`claude/project-thread-kckph0-test-opt-measure`:

- Every test-directory compile edge of the `ci_full_defconfig` tree (1,036
  on clang, 1,037 on g++-14, PCH edges included), cold, no compiler cache,
  nothing linked, dealt into 12 shards per compiler. Each shard configured
  all three levels and compiled every chunk of ten TUs at each level in turn,
  so every comparison is the same TU on the same runner. The figures are
  summed user + system CPU per compile.
- A first run that gave each level its own runners (run 48974554811) is
  discarded: hosted runners in one run were five different CPU models
  (EPYC 7763 and 9V45, Xeon 8573C, 6973P-C, 6975P-C), and the same shard's
  TUs took 118 to 202 CPU-minutes depending on where they landed. In the
  paired run the per-shard reduction stayed within 1-3% (clang -O2), 8-12%
  (clang -O1), 5-8% (g++ -O2) and 24-33% (g++ -O1).
- On the TUs of 60 s or more (129 on clang, 148 on g++-14) the cuts are
  slightly larger: clang -O2 3.0%, -O1 11.9%; g++-14 -O2 8.8%, -O1 33.7%.
- Peak RSS is unchanged at every level (4.33 GiB clang, 10.32 GiB g++-14):
  the largest TUs are bounded by the front end, so a lower level does not
  let anything leave `heavy_tu`.
- "Other compile" is unchanged by construction: a configure without the
  knob and at `default` give identical `compile_commands.json`, and at
  `O2`/`O1` exactly the 1,017 objects of test-directory targets change,
  all keeping `-DNDEBUG` (the run's flags job; the only other differences
  are the generated `kythira_build_version.cpp` paths, which name the
  build directory).

The expectation below was right for g++-14 and wrong for clang. Why was
not traced; a likely reason is that clang's -O2 pipeline is nearly its -O3
one and its -O1 still inlines and generates most of the same code, unlike
g++'s. Either way clang misses the
Requirement 1.5 gate (25% on both compilers) by a wide margin before the
Test step is measured. The Build and Test columns were therefore not
measured.

### Expected result (written before the measurement)

Backend is 70% of a test TU's compile time. Typical compiler behaviour puts
-O1 code generation at roughly half of -O3's for template-heavy C++, and -O2
somewhere between. If that holds here, -O1 would cut test-TU compile time by
something like 30-40% and -O2 by 10-20%. Test run time would grow by an
unknown amount; the coverage leg runs the suite unoptimised and instrumented,
so the ceiling is known to be tolerable.

## Component 1: The knob (Requirement 2)

Top-level `CMakeLists.txt`, near `KYTHIRA_TEST_TIMEOUT_SCALE`:

```cmake
set(KYTHIRA_TEST_OPTIMIZATION "default" CACHE STRING
    "Optimisation for test targets in Release builds: default (Release flags), O2 or O1")
set_property(CACHE KYTHIRA_TEST_OPTIMIZATION PROPERTY STRINGS default O2 O1)
```

`cmake/kythira_test_helpers.cmake`:

```cmake
# Call at the top of a test directory's CMakeLists.txt, before any target.
macro(kythira_apply_test_optimization)
    if(CMAKE_BUILD_TYPE STREQUAL "Release"
       AND NOT KYTHIRA_TEST_OPTIMIZATION STREQUAL "default")
        string(REGEX REPLACE "-O[0-9s]" "-${KYTHIRA_TEST_OPTIMIZATION}"
               CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE}")
        set_property(DIRECTORY PROPERTY KYTHIRA_TEST_OPTIMIZATION_APPLIED ON)
    endif()
endmacro()
```

Why a macro over `CMAKE_CXX_FLAGS_RELEASE`:

- `CMAKE_CXX_FLAGS_<CONFIG>` is a directory-scoped variable; setting it in
  `tests/CMakeLists.txt` affects targets of that directory and its
  subdirectories and nothing in the parent or siblings. That is exactly the
  "test targets only" scope Requirement 2.4 needs.
- It replaces `-O3` rather than appending `-O1`. Appending would also work
  (last `-O` wins on both compilers) but leaves a confusing command line, and
  sccache keys on the literal arguments either way.
- `-DNDEBUG` stays because only the `-O` token is replaced
  (Requirement 2.3).
- A macro, not a function, so the variable is set in the caller's scope.

Every `tests/` and `services/*/tests/` `CMakeLists.txt` calls it on its first
line after `include(kythira_test_helpers)`. Subdirectories such as
`services/*/tests/docker` inherit it.

### The non-test check (Requirement 2.4)

At the end of the top-level `CMakeLists.txt`, a loop over
`BUILDSYSTEM_TARGETS` of the `src/`, `cmd/` and `services/*/{src,cmd}`
directories fails configure if any of those directories has
`KYTHIRA_TEST_OPTIMIZATION_APPLIED` set. That catches a test helper call
copied into the wrong file.

### Opting back (Requirement 4.2, 4.3)

A target that must keep Release flags gets
`target_compile_options(<t> PRIVATE -O3)` through a helper
`kythira_keep_release_opt(<t>)`, which also sets the property
`KYTHIRA_TEST_KEEP_RELEASE_OPT` for the record. Since the last `-O` wins,
this restores -O3 for that target only. The helpers that register
`performance`/`benchmark`-labelled tests call it.

## Component 2: PCH (Requirement 3.1)

`kythira_test_pch` is defined in `tests/CMakeLists.txt`, so it gets the same
directory flags as the tests there. `services/kinesis/tests/` reuses it with
`REUSE_FROM kythira_test_pch`, so it must call the macro too and compile at
the same level. Matching flags keep the PCH valid for every consumer: GCC
silently ignores a `.gch` built with different options (the build passes
but loses the PCH), and clang rejects a PCH whose language options differ.
A target that opts back to -O3 must not use `REUSE_FROM`; it gets its own
PCH from its own `target_precompile_headers()` instead.

## Component 3: CI (Requirement 5)

If the gate passes, the chosen level goes into the configure line of the
affected jobs and into each job's `check-build-config.py --expect` list.
The publishing workflows (`nightly.yml`, release, AMI and Docker builders)
are left alone and gain an `--expect KYTHIRA_TEST_OPTIMIZATION=default` so a
future copy-paste is caught.

The switch lands as one commit. Every test TU's sccache key changes, so the
first `main` run after it is a cold build of the test TUs on each leg: about
the "after a change to widely included headers" cost the `no-folly` job's
comment records (63.8 min on clang x64), once.

## Correctness Properties

1. With `default`, `compile_commands.json` is byte-identical to today's.
2. With `O1`, no compile command outside test directories changes.
3. Every test command line still contains `-DNDEBUG`.

Properties 1 and 2 are checked by diffing `compile_commands.json` in task 2.

## Risks

- **Slower Test step** eating the build saving. Requirement 1.5 caps it.
- **Timing-sensitive tests** that pass at -O3 by being fast enough. Treated
  as findings (Requirement 4.1); the coverage leg already shows the suite
  passes unoptimised, so these should be few.
- **Diverging from what ships.** Tests no longer exercise the exact -O3 code
  the binaries run. Mitigations: shipped binaries' own code under `src/` is
  still -O3 in the test executables (libraries keep their flags); the
  real-cloud, container and nightly suites run the shipped binaries; and the
  stdexec GCC miscompile shows -O3-only bugs exist, which is why
  `future-backend-compat` should keep one leg at `default` if the matrix
  allows it.

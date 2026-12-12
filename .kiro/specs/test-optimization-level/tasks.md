# Implementation Plan — Optimisation Level for Test Executables

## Status: CLOSED — 3/6 tasks complete, 3 not needed

**Last Updated**: December 12, 2026. The gate failed on clang++-18 and Clark
chose to close the spec with the knob at `default` (tasks 2 and 5 done;
3, 4 and 6 apply only to an adoption).

## Overview

Add a test-only optimisation knob with a do-nothing default, measure -O3,
-O2 and -O1 on CI's compilers, and turn it on in CI only if the gate in
Requirement 1.5 passes.

Reference material to read before starting:
- `.kiro/specs/test-optimization-level/design.md`.
- The top-level `CMakeLists.txt` comment above
  `CMAKE_MAP_IMPORTED_CONFIG_RELWITHDEBINFO` (why NDEBUG must not change) and
  the GCC 13 stdexec `-fno-strict-aliasing` block.
- `cmake/kythira_test_helpers.cmake`, `kythira_scale_test_timeouts()`: the
  per-directory hook to copy.
- `.kiro/specs/mold-linker/tasks.md` task 1: how a throwaway CI measurement
  was run and recorded here before.

## Task Dependency Graph

```json
{
  "waves": [
    {"wave": 1, "tasks": [1, 2], "description": "Knob with default off, then the throwaway measurement that uses it"},
    {"wave": 2, "tasks": [3], "description": "Fix or opt back every test that fails only at the lower level"},
    {"wave": 3, "tasks": [4, 5], "description": "Adopt in CI if the gate passes; docs either way"},
    {"wave": 4, "tasks": [6], "description": "Confirm on main"}
  ]
}
```

## Tasks

- [x] 1. The knob (Requirement 2, 3.1)
  - `KYTHIRA_TEST_OPTIMIZATION` cache variable; `kythira_apply_test_optimization()`
    and `kythira_keep_release_opt()` in `cmake/kythira_test_helpers.cmake`;
    called from `tests/` and every `services/*/tests/`.
  - Configure-time check that no non-test directory has it applied.
  - Benchmark/performance helpers keep Release flags.
  - Diff `compile_commands.json` for `default` (identical) and `O1` (only
    test directories change, `-DNDEBUG` everywhere).
  - _Requirements: 2.1-2.5, 3.1, 4.3_
  - Done December 11, 2026 in `cmake/kythira_test_optimization.cmake`
    (included by the top-level `CMakeLists.txt` and by
    `kythira_test_helpers.cmake`), called first in `tests/` and in all 13
    `services/*/tests/`; their `docker/` subdirectories inherit it.
    Differences from the design:
    - The benchmark opt-back runs once, at the end of the top-level
      `CMakeLists.txt` (`kythira_finish_test_optimization()`), over every
      test directory's tests labelled `performance` or `benchmark`, instead
      of inside each registering helper: those labels are set by
      `set_tests_properties()` in dozens of places, not by one helper.
    - An opted-back target sets `DISABLE_PRECOMPILE_HEADERS`: g++-13
      rejects a PCH built at another -O level (`-Winvalid-pch`, "differing
      settings of '-munroll-only-small-loops'"), and CMake 3.28 cannot
      unset `PRECOMPILE_HEADERS_REUSE_FROM` once set.
    - The leak check looks for the test level in non-test directories
      rather than any flag difference, so a directory with a deliberate
      flag change of its own would not fail every configure.
    - The configure check also fails a test directory that defines targets
      but did not get the level (a new `services/<svc>/tests/` that forgot
      the call).
    - `cmd/kythira_node`'s `kythira_node_cluster_test` is a test defined
      outside the test directories and stays at the Release level.
    - Checked on a model tree (top-level, `src/`, `tests/` with a shared PCH,
      a `tests/` subdirectory, `services/foo/{src,tests}`): `default`
      gives byte-identical compile commands, `O1`/`O2` change only test
      directories and keep `-DNDEBUG`, a `performance` test gets `-O3` and
      no PCH, Debug is untouched, `O0` is refused, and a leak or a missed
      test directory fails configure. The same `compile_commands.json` diff
      on the real tree runs in task 2's workflow, which configures it
      anyway.

- [x] 2. Measure (Requirement 1)
  - Throwaway `test-opt-measure.yml` on a scratch branch; six cold builds
    (clang++-18 and g++-14 x64 at default, O2, O1), each suite run three
    times. Fill in `design.md`'s table. Decide the gate.
  - _Requirements: 1.1-1.5_
  - Compile half done December 12, 2026 (run 48987968488, results and
    method in `design.md`): -O1 cuts test-TU compile CPU by 10.9% on
    clang++-18 and 30.9% on g++-14; -O2 by 1.8% and 6.6%. The gate
    (25% on both compilers) fails on clang, so the Test step was not
    measured. Full-tree `compile_commands.json` check (owed by task 1)
    passed in the same run. Whether the g++ legs alone should move to -O1
    is Clark's call, since Requirement 1.5 asks for both compilers.
  - Closed December 12, 2026: Clark chose not to adopt -O1 on the g++
    legs alone, so the Test step is not measured.

- [ ] 3. (Not needed: no level adopted.) Tests that fail only at the lower level (Requirement 4)
  - Investigate each; fix real races and undefined behaviour; opt back only
    tests that genuinely need speed, with a comment.
  - _Requirements: 4.1, 4.2_

- [ ] 4. (Not needed: the gate failed.) Adopt in CI, if the gate passed (Requirement 5.1, 5.2, 3.2)
  - Pass the level in `Build & Test`, `no-folly`, `config-variants`,
    `future-backend-compat` (keeping one `future-backend-compat` leg at
    `default` if the matrix allows); `--expect` it in
    `check-build-config.py`; `--expect ...=default` in publishing workflows.
  - Land as one commit so each leg rewarms its cache once.
  - _Requirements: 3.2, 5.1, 5.2_

- [x] 5. Documentation (Requirement 5.3, 5.4)
  - Describe the knob, the measurement and local reproduction in the build
    docs; record the outcome in `doc/TODO.md`. If the gate failed, close the
    spec here with the knob at `default`.
  - _Requirements: 5.3, 5.4_
  - Done December 12, 2026: "Test optimization level" in
    `doc/ci_build_cache.md`; outcome in `doc/TODO.md`; spec closed here.

- [ ] 6. (Not needed: nothing adopted.) Confirm on `main`
  - First warm `main` run after adoption: Build and Test step times per leg
    against the run before the switch; record here.
  - _Requirements: 1.5_

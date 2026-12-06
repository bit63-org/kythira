# Implementation Plan — Optimisation Level for Test Executables

## Status: 0/6 tasks complete

**Last Updated**: December 4, 2026 (spec written).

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

- [ ] 1. The knob (Requirement 2, 3.1)
  - `KYTHIRA_TEST_OPTIMIZATION` cache variable; `kythira_apply_test_optimization()`
    and `kythira_keep_release_opt()` in `cmake/kythira_test_helpers.cmake`;
    called from `tests/` and every `services/*/tests/`.
  - Configure-time check that no non-test directory has it applied.
  - Benchmark/performance helpers keep Release flags.
  - Diff `compile_commands.json` for `default` (identical) and `O1` (only
    test directories change, `-DNDEBUG` everywhere).
  - _Requirements: 2.1-2.5, 3.1, 4.3_

- [ ] 2. Measure (Requirement 1)
  - Throwaway `test-opt-measure.yml` on a scratch branch; six cold builds
    (clang++-18 and g++-14 x64 at default, O2, O1), each suite run three
    times. Fill in `design.md`'s table. Decide the gate.
  - _Requirements: 1.1-1.5_

- [ ] 3. Tests that fail only at the lower level (Requirement 4)
  - Investigate each; fix real races and undefined behaviour; opt back only
    tests that genuinely need speed, with a comment.
  - _Requirements: 4.1, 4.2_

- [ ] 4. Adopt in CI, if the gate passed (Requirement 5.1, 5.2, 3.2)
  - Pass the level in `Build & Test`, `no-folly`, `config-variants`,
    `future-backend-compat` (keeping one `future-backend-compat` leg at
    `default` if the matrix allows); `--expect` it in
    `check-build-config.py`; `--expect ...=default` in publishing workflows.
  - Land as one commit so each leg rewarms its cache once.
  - _Requirements: 3.2, 5.1, 5.2_

- [ ] 5. Documentation (Requirement 5.3, 5.4)
  - Describe the knob, the measurement and local reproduction in the build
    docs; record the outcome in `doc/TODO.md`. If the gate failed, close the
    spec here with the knob at `default`.
  - _Requirements: 5.3, 5.4_

- [ ] 6. Confirm on `main`
  - First warm `main` run after adoption: Build and Test step times per leg
    against the run before the switch; record here.
  - _Requirements: 1.5_

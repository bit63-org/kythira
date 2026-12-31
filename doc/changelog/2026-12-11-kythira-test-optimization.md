- **`KYTHIRA_TEST_OPTIMIZATION`.** A cache variable (`default`, `O2`,
  `O1`) that, in a Release build, compiles test targets in `tests/` and
  `services/*/tests/` at the chosen level while keeping `-DNDEBUG`.
  `default` leaves every compile command as it was; nothing that ships
  changes at any level, and configure fails if the level reaches a
  non-test directory or misses a test directory. Tests labelled
  `performance` or `benchmark` keep the Release level. CI does not use it
  yet: .kiro/specs/test-optimization-level/ measures it first.

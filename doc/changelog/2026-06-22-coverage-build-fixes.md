- **Coverage build fixes**: `cmd/` subdirectories excluded from CMake build when
  `ENABLE_COVERAGE=ON` to prevent `GcovrMergeAssertionError` (header-only classes
  compiled in both test TUs with `FIU_ENABLE` and node binaries without it produced
  conflicting gcov line-number metadata). `tests/docker_chaos/` excluded from gcovr
  (binaries compiled but never run by ctest). Coverage floor raised: 79.9% → 80.3%.

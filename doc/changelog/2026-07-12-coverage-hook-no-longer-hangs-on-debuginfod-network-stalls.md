- **Coverage hook no longer hangs on debuginfod network stalls**: the
  pre-commit coverage-ratchet step intermittently took several minutes to
  what looked like an indefinite hang at "[coverage] Measuring ...". Root
  cause: `llvm-profdata-18`/`llvm-cov-18` on this system are built with
  debuginfod (libcurl) support, and `DEBUGINFOD_URLS` is set globally in the
  environment; left alone, both tools attempt a network round-trip per test
  binary to fetch debug info they already have embedded locally, and in this
  network-restricted environment those connections stall (silently dropped,
  not refused) instead of failing fast. Confirmed directly — clearing
  `DEBUGINFOD_URLS` took the coverage report over all 306 test binaries from
  66 minutes wall clock down to 1.9 seconds. Fix: explicitly clear
  `DEBUGINFOD_URLS` for both the `llvm-profdata` merge and `llvm-cov` report
  invocations. An earlier, incorrect diagnosis had attributed this to LLVM's
  internal thread pool and worked around it with `--num-threads=1`; that
  workaround is superseded by this fix.

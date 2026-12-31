- **The Coverage job uses far less disk.** Two Coverage jobs on the
  shared bit63 host held about 220 GiB each, and on 2026-12-22 the host
  disk filled and killed about ten jobs. Coverage builds now compile with
  `-gline-tables-only` instead of Debug's full `-g`
  (`KYTHIRA_COVERAGE_DEBUG_INFO`): coverage reads only the LLVM coverage
  sections, so the type and variable DWARF was dead weight. On
  `beast_server_test` it shrinks the object from 75 to 43 MB and the
  binary from 146 to 63 MB, with the same `llvm-cov` report. Test
  processes now merge into one profile per binary (`%m`) instead of
  leaving one per process (`%p-%m`); the counts are the same. The job
  deletes object files and archives once the binaries are linked, and
  prints a per-kind disk table after the build and after the tests.
  That table showed the executables still held 117 GiB of a 135 GiB
  build, mostly symbol tables, so the job also links with mold's
  `--strip-all` (`KYTHIRA_COVERAGE_STRIP`, off by default), which keeps
  the coverage sections llvm-cov reads: 63 MB to 18 MB on
  `beast_server_test`, with byte-identical `llvm-cov` output. Crash
  backtraces in the coverage build are unsymbolized as a result.

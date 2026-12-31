- **The stdexec full suite runs as three parallel parts, and started
  `main` CI runs are no longer cancelled.** The "Full suite (stdexec
  future backend)" leg took about 6 hours on PR #1426, 5 h 24 m of it
  Build: its last ~140 steps were `heavy_tu` pool members compiling one
  at a time. `scripts/ctest-shard.py` now splits the build and its tests
  into three jobs, "Full suite (stdexec future backend, part N of 3)",
  each building only what its tests need while together still building
  the whole default target set; a small job keeps the required check's
  old name and passes when every part does. On its first green run
  (PR #1445) the parts took 1 h 31 m, 1 h 26 m and 3 h 06 m of Build.
  Separately, `scripts/cancel_stale_runs.py` no longer cancels a `main`
  run that has started (PR #1448): main's runs are the only ones that
  write the compiler cache PR builds read, and all 28 main CI runs from
  2026-12-29 to 12-30 had been cancelled, leaving PR builds nearly cold.

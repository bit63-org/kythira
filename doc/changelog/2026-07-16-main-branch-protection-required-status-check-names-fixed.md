- **`main` branch protection required-status-check names fixed**: discovered
  while waiting on PR #55's auto-merge — `required_status_checks.contexts`
  still listed the pre-matrix job names (`Build & Test (g++-13)`,
  `Build & Test (clang++-18)`) from before CI was split into an arm64/x64
  matrix, so GitHub was waiting indefinitely for checks that no longer post
  under those exact names (`Build & Test (g++-13, x64)`, `..., arm64`,
  `Build & Test (clang++-18, x64)`, `..., arm64`), blocking auto-merge on
  every PR against `main` regardless of actual CI outcome. Updated to the
  four current matrix job names plus `Coverage (clang++-18)`.

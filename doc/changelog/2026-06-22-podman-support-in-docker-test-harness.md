- **Podman support in Docker test harness**: `tests/docker_chaos/os_faults.hpp` now
  provides `container_runtime()` (reads `$KYTHIRA_CONTAINER_RUNTIME`, default
  `"docker"`) and `compose_prefix()` (reads `$KYTHIRA_COMPOSE_COMMAND`, defaults to
  `[runtime, "compose"]`); all command-vector builders use these instead of the
  hardcoded `"docker"` string. `tests/docker_chaos/CMakeLists.txt` auto-detects
  `docker` then `podman` via `find_program`, exposes `CONTAINER_RUNTIME` and
  `COMPOSE_COMMAND` CMake cache variables, and forwards both as env vars into every
  scenario-test invocation.

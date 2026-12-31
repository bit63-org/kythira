- **Fixed `docker/chaos_node/Dockerfile`'s long-standing inability to
  build `chaos_node` at all, via `.kiro/specs/chaos-node-host-build/`
  — plus two more genuine, previously-hidden bugs found and fixed
  along the way once the image could finally build and start for the
  first time.** The Dockerfile's builder stage tried to compile
  `chaos_node` in-container from a small, hand-maintained `apt-get`
  list that never included folly (not apt-installable on Ubuntu 24.04
  at all), so `cmd/chaos_node`'s CMake target was never even defined
  there — `ninja: error: unknown target 'chaos_node'` on every attempt.
  Fixed by building `chaos_node` once on the host, using the project's
  real, already-proven vcpkg-based CMake configuration (the same shape
  `ci.yml` already uses), and collapsing the Dockerfile to a single
  runtime-only stage that just packages the already-built binary —
  `tests/docker_chaos/CMakeLists.txt`'s `docker-chaos-image` target now
  depends on the `chaos_node` CMake target and stages
  `$<TARGET_FILE:chaos_node>` before invoking `docker build`. Verified
  on real arm64 hardware across 6 `workflow_dispatch` runs of
  `arm64-docker-smoke-test.yml`: the image now builds and tags
  `kythira-chaos-node:dev` successfully every time.

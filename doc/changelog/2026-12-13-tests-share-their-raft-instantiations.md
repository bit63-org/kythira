- **Tests share their Raft instantiations.** 51 tests that each
  instantiated and optimized their own copy of the same `node<>` (and,
  for the Redis gateway tests, the same `redis_gateway<>`) now start
  from canonical bundles in `tests/support/raft_bundles.hpp`,
  `tests/support/multi_raft_bundles.hpp` and
  `services/redis/tests/support/redis_raft_bundles.hpp`, declared
  `extern template` and compiled once in
  `kythira_test_raft_instantiations` and
  `kythira_redis_test_raft_instantiations`. Cold compile CPU for those
  tests, the seven shared objects included, fell 39% on clang++-18
  (3,209 s to 1,952 s) and 33% on g++-14 (2,375 s to 1,591 s). The HSM
  module is now compiled once for `hsm_node` and `kythira_node`, and
  `scripts/check_duplicate_raft_bundles.py` warns in CI when a test
  copies a canonical bundle instead of naming it
  (`.kiro/specs/shared-raft-instantiations/`, complete).

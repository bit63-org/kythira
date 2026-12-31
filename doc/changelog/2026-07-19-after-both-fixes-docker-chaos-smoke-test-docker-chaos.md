- After both fixes, `docker_chaos_smoke_test`,
  `docker_chaos_election_recovery_test`, and
  `docker_chaos_crash_recovery_test`'s `follower_crash_and_catch_up`
  case all pass cleanly on real arm64 hardware — but
  `crash_recovery_test`'s `leader_crash_and_reelection` case still
  fails ("no leader elected within timeout" after `docker kill`-ing
  the leader), a third, deeper, **not yet fixed** finding (leading
  hypothesis: `tcp_rpc.hpp`'s `connect_to()` doesn't actually bound
  `connect()`'s own blocking time on Linux, so a `RequestVote` RPC to
  a just-killed peer can block well past the configured 100ms
  `rpc_timeout`) — deliberately not chased further in this pass, since
  confirming and fixing it properly would touch core RPC/retry logic
  used far beyond `chaos_node`. See `.kiro/specs/chaos-node-host-build/tasks.md`'s
  Task 5 and `doc/TODO.md`'s Minor Enhancements for the full writeup;
  4 of 7 `docker_chaos` scenario-test files remain unverified against
  the now-working image as a result.

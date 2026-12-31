- **A cold peer name no longer stalls a Raft leader's heartbeats.**
  `boost_beast_client` resolved a new connection's peer on the calling
  thread, which for a leader is its tick, and the resolver let a cold
  name hold that thread for up to its one-second cap. Under rootless
  Podman, a learner whose name aardvark-dns did not know yet stalled
  S3 leader s3-5's heartbeats for ~1 s and cost it the leadership.
  `net_resolve::resolve_or_notify()` never waits: a cold name comes
  back pending and the lookup calls back when it finishes, and the
  Beast client sends that RPC from there (still failing it at the
  cold-wait cap or the RPC timeout), while the tick goes on to the
  other peers. `beast_client_test` shows a live peer's heartbeat
  answered at once while a peer's 600 ms lookup is still running (it
  waited 604 ms before), using `net_resolve::testing::scoped_lookup`
  to make a name slow.

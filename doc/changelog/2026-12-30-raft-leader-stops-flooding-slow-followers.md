- **A Raft leader no longer floods a slow or restarting follower with
  heartbeats.** While a batch of entries was in flight to a follower,
  every client command and every multi-raft tick (2 ms) sent that
  follower an empty stand-in AppendEntries instead, each one retried up
  to five times on failure. A follower that answered slowly or reset
  connections soon had hundreds outstanding: in the khold docker
  colocated test the leader held both restarted peers at the transport's
  100-connection cap for two minutes, every new connection was reset
  (the batch's own retries too), nothing committed, and reads answered
  "repairing" until the test gave up. This can happen in production:
  khold_node uses the same transport and cap, and the cap is per server,
  shared by every group on it. Now a follower has at most one stand-in
  in flight, stand-ins go at most twice per heartbeat interval, are not
  retried, and time out after half an election timeout. A follower that
  answers still hears from its leader every heartbeat interval; one that
  stalls a stand-in hears again within that half election timeout plus
  half an interval, before its own election timer runs out. New test
  `raft_standin_heartbeat_test` (a silent follower is sent 1 stand-in in
  a second of writes; 918 before).

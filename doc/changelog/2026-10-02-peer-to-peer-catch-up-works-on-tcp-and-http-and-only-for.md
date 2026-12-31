- **Peer-to-peer catch-up works on TCP and HTTP, and only for real gaps**
  (`.kiro/specs/peer2peer-log-replication/` Requirements 4.1/4.2, 5.2). A
  follower now fetches from a peer only when the highest `last_log_index` its
  replicator has heard of exceeds its own by more than
  `catch_up_gap_threshold` (default 50), a value it had never read.
  `fetch_log_entries` now rides `tcp_rpc`, `tls_tcp_rpc`, all three HTTP
  transports and all three CoAP backends (`/raft/fetch_log_entries`), where
  catch-up had compiled down to a no-op.

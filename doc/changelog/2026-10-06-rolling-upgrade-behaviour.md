- **Rolling-upgrade behaviour.** A peer that answers an extension RPC with
  HTTP 404/501 or CoAP 4.04/5.01 raises the new, non-retryable
  `rpc_not_implemented_exception`. Raft counts such a pre-vote as granted, so
  a cluster part-way through the upgrade keeps electing leaders; each node
  warns once per older peer and counts every occurrence in
  `raft.pre_vote.peer_not_implemented`. A TimeoutNow answered that way ends
  the transfer with `leader_transfer_unsupported_exception`. A server with no
  extension handler registered answers 501 (HTTP) or 5.01 (CoAP); the
  mandatory RPCs keep their existing status codes.

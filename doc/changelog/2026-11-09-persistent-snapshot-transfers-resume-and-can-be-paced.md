- **Persistent snapshot transfers resume and can be paced.** A leader
  that loses a transfer partway sends the same checkpoint again, and the
  follower answers with how much it already has, so the transfer goes on
  from there instead of from zero. `raft_configuration::_snapshot_pacer`
  (a shared `snapshot_pacer`, unlimited when unset) caps the snapshot
  bytes a node sends across all its groups.

- **A new leader's read includes every write acknowledged before it.**
  `read_state()` confirmed leadership with a round of heartbeats and then
  returned whatever the state machine held. A leader only knows the whole
  committed prefix once it has committed an entry of its own term (Raft
  thesis §6.4), so a leader elected after its predecessor acknowledged a
  write, but before the followers learned that write's commit, served
  state without it. A read now serves the state machine only once it has
  applied the read index: the commit index, or, while the leader has not
  committed an entry of its term, its election no-op. Until then the
  read waits on the commit waiter within its own timeout, and it fails at
  once (`raft_read_request_failed`, reason `apply_stalled`) if the state
  machine has stopped applying committed entries, where it used to serve
  state that left them out. Errors the confirmation step raises (leadership
  lost, a higher term) are no longer also counted as
  `heartbeat_collection_failed`; they keep their own
  `raft_read_request_aborted` metric.

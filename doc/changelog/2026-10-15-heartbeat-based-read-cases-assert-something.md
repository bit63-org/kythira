- **Heartbeat-based read cases assert something.** The eight placeholders
  in `raft_heartbeat_based_read_state_property_test` now drive the shared
  three-node simulator cluster, plus a ninth case for the stale read
  above. `cluster::isolate()` also cuts the raw client's node, which
  otherwise relayed messages to an isolated node. Two cases in
  `raft_linearizable_operations_property_test` submitted commands the
  test state machine rejects; they now submit real PUTs.

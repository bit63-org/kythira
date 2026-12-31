- **Two pre-existing `raft.hpp` bugs found and fixed** while wiring
  `ca_cluster_node`'s multi-node tests (not part of the certificate-authority
  spec's own scope, but blocking correct multi-node behavior):
  - `read_state()`'s quorum check used
    `raft_future_collector<T>::collect_majority()`, which computed
    `(followers.size()/2)+1` — wrongly requiring acknowledgment from *every*
    follower in a 3-node cluster instead of a majority *including* the
    leader's implicit self-vote. This made linearizable reads unavailable
    with exactly one node down, in any cluster size. Fixed with
    `collect_all_with_timeout()` plus an explicit
    `required_follower_acks = (heartbeat_futures.size() + 1) / 2`.
  - After a restart/election, previously-persisted log entries from a prior
    term were never retroactively committed, stalling `read_state()`/state
    application indefinitely. Fixed via the standard Raft no-op-on-election
    technique: `ca_cluster_node` submits a `ca_command_type::noop` command
    immediately upon becoming leader.
  - Added `node<Types>::known_leader()` public accessor needed for
    `ca_cluster_node`'s redirect-to-leader HTTP routes.

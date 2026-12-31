- **A second learner added while the first is still committing keeps
  replicating** (`include/raft/raft.hpp`). Committing the first learner's
  configuration entry rolled the leader back to that configuration and
  dropped the second learner from replication, so it never heard from the
  leader again and, once promoted, could elect itself leader of its own
  one-node cluster. A committed configuration entry with a later one behind
  it in the log is now superseded: it no longer replaces the configuration
  or prunes replication targets.

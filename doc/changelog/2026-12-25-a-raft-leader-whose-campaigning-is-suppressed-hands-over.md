- **A Raft leader whose campaigning is suppressed hands over instead of
  stranding the group.** `node::set_campaign_suppressed` used to step a
  leader down at once. When the last write had committed on the leader
  and the witness only, the other data member lacked it, the witness
  refused to vote for that member, and nobody could ever lead (khold
  module run 51688841084, `raft_campaign_suppressed_test`). Now the
  leader steps down at once only if another data member holds every
  entry; otherwise it refuses commands, catches that member up and sends
  it TimeoutNow, retrying from the tick until it is deposed.

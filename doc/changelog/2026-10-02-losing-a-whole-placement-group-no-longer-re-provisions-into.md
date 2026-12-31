- **Losing a whole placement group no longer re-provisions into it**
  (`include/raft/raft.hpp`, quorum-management Req 9.2). When every voter of
  a group is unreachable and the rest hold a majority, the leader replaces
  each one in the surviving group with the fewest members, promotes the
  replacement past that group's target, then removes and decommissions the
  dead voter. The emptied group is not refilled while other groups hold
  surplus voters for it.

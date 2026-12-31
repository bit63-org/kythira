- **A khold member being rebuilt no longer takes over and loses
  blocks.** A data replica that comes back behind the leader's log
  installs the leader's snapshot (or receives `restored` entries) and
  holds the whole log long before its blocks are rebuilt. Raft only
  compares logs, so if the leader died in that window the rebuilding
  replica could win the election; it then needed the old leader's copy
  of what it missed, and once the old leader was back its own unfinished
  writes there had been truncated to suspect, so khold recorded blocks
  lost and reads failed with `io_error`. Three servers killed and
  restarted one at a time were enough (the khold Module's co-located
  container scenario on main). A member now holds its campaigns while it
  is being rebuilt, so the group waits for the old leader; after 30 s
  with no progress it campaigns anyway, so a peer lost for good cannot
  stop the group forever. A member restarting from its own snapshot also
  no longer marks its whole column suspect when the snapshot's last
  entry is a lagging or in-sync marker.

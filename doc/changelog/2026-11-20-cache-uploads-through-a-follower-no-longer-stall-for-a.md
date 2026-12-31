- **Cache uploads through a follower no longer stall for a second**
  (GitHub issue 942). When a node that was not the shard's leader relayed a
  `PUT` to the leader, it removed the client's `Expect: 100-continue` and
  never answered it. curl sends that header for any body over 1 MiB, then
  holds the body for a second waiting for `100 Continue`. With round-robin
  over three nodes, two in three uploads paid that second: a 2 MB `PUT`
  took 1.07 s through a follower and 0.05 s at the leader. The relaying
  node now answers `100 Continue` itself once it has connected to the
  leader.

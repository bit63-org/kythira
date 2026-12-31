- The Req 19.9 `dual_follower_kill_5_node_cluster` Docker healing test exists,
  with `docker/docker-compose.quorum-5.yml`, and the positional `node`
  constructor is `[[deprecated]]` with all 121 in-tree call sites moved to
  `node_config` (Req 17.3/17.4).

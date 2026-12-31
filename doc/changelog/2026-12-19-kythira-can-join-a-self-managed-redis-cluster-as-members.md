- **Kythira can join a self-managed Redis Cluster as members.**
  `KYTHIRA.CLUSTER JOIN <seed> [MEMBERS n]` checks every node's version
  against the pinned table (Redis 7.2-8.4, Valkey 7.2-9.0) and starts `n`
  members, named `kythira-<n>`, that speak the cluster bus as primaries:
  they gossip, mark and clear failures and vote in failovers by Redis's
  rules. A member is a catalog job with a short lease, so when its gateway
  fails another gateway with a free bus port (`KYTHIRA_REDIS_CLUSTER_BUS_PORT`)
  takes it over at its own address before the Redis nodes would mark it
  `FAIL`; a gateway that cannot renew the lease stops speaking for the
  member first. `KYTHIRA.CLUSTER LEAVE` makes every node forget the
  members; `MEMBERS` lists them. Built with `CONFIG_REDIS_CLUSTER_MEMBER`
  (off by default until the membership tests run). A gateway running a
  member answers its clients as that member: `CLUSTER NODES`, `SLOTS`,
  `SHARDS`, `INFO`, `MYID` and `MYSHARDID` show the Redis Cluster as the
  member sees it, and a key in a slot a Redis node owns gets `-MOVED` to
  that node (`-CLUSTERDOWN` when nobody owns it, `-CROSSSLOT` across
  slots). `KYTHIRA.CLUSTER IMPORT <slots>` moves slots from the Redis
  nodes into a member one at a time with `MIGRATE`, so clients follow
  `-ASK` during the move and `-MOVED` after it; the gateway accepts the
  `RESTORE-ASKING` that `MIGRATE` sends. `KYTHIRA.CLUSTER EXPORT <slots>
  TO <node id>` moves them back to a Redis primary the same way, with
  Kythira routing `-ASK`/`-TRYAGAIN` during the move. `STEP n` moves `n`
  slots together, so a whole cluster moves in seconds (about a minute on
  Valkey), and an import keeps emptied Redis primaries from turning into
  replicas of the member. A container scenario runs the whole membership
  (join, import, failover, export, leave) against every pinned Redis and
  Valkey version under go-redis and redis-py cluster clients while the
  gateway holding the member is killed (`.kiro/specs/redis-migration-tooling/`
  tasks 12-15).

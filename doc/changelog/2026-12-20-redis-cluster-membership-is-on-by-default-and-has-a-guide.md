- **Redis Cluster membership is on by default and has a guide.**
  `CONFIG_REDIS_CLUSTER_MEMBER` now defaults to `y`; a gateway still runs
  no member until `KYTHIRA_REDIS_CLUSTER_BUS_PORT` is set.
  `doc/redis-cluster-membership.md` covers when to use membership rather
  than phase A's paths, the pinned Redis and Valkey versions and the
  upgrade rule, configuration, and the join, import, export and leave
  runbook. A slot an import or export refused can now be asked for again
  once the cause is fixed; before, the member kept ignoring it until its
  gateway changed (`.kiro/specs/redis-migration-tooling/` task 16).

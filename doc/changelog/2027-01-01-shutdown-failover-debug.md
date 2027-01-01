- **`SHUTDOWN`, `FAILOVER` and `DEBUG`.** `SHUTDOWN` stops the node as
  its stop signal does, `FAILOVER` hands every group the node leads to
  another replica, and `DEBUG` (off unless `KYTHIRA_REDIS_ENABLE_DEBUG`
  is on) answers the subcommands client test suites use as Redis 7.4
  does and refuses those that would crash or reload a node on purpose
  (`.kiro/specs/redis-general-data-types/` task 45).

- **Redis migration nodes.** `KYTHIRA_REDIS_ROLES=migration` runs a node
  that holds no data, serves no clients and runs only migration workers
  over the data-layer API, with a `migration` layer identity that data
  nodes accept for `KYTHIRA.DATA` and refuse for `KYTHIRA.CALL`. Draining
  a node in the layer membership group now hands its jobs back, so a job
  moves between a front end and a migration node either way. The shared
  `layer_roles.hpp` knows the name; other services still refuse it
  (`.kiro/specs/redis-migration-tooling/` task 8, Requirement 8.2-8.3).

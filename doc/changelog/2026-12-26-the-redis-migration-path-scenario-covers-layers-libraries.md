- **The Redis migration path scenario covers layers, libraries and the
  cut-over.** `migration_paths_test` now moves a running copy from a
  co-located front end onto a `migration` node and back by draining
  them in the layer membership group, splits and merges the cluster's
  layers (kv3's replicas evacuated to a joining data node and back)
  while Kythira replicates Redis and Valkey replicates Kythira, checks a
  function library arrives on all six paths, and runs each bulk copy's
  catch-up under `CLIENT PAUSE WRITE` on its source
  (`.kiro/specs/redis-migration-tooling/` task 11d).

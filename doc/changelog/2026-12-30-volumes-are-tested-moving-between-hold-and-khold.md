- **Volumes are tested moving between hold and khold.** A new
  simulation (`khold_backend_migration_sim_test`) runs khold's real
  controller, groups and copier against antikythera's real hold volume
  master and a modelled hold data path, under guest writes, and moves
  volumes hold to khold and back, attached and detached, and stopped
  midway each way. It checks every block read stays linearizable, epochs
  never go back, exactly one backend serves each volume, and no lineage
  key is destroyed; it found both fixes above. The antikythera pin moves
  to the hold master's `delete_migrated()`.

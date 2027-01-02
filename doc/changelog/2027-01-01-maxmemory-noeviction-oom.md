- **Redis `noeviction` refuses writes past maxmemory.** With `CONFIG SET
  maxmemory` and the default `maxmemory-policy noeviction`, writes that
  grow the data answer `-OOM command not allowed when used memory >
  'maxmemory'.` once the groups a node leads are over its budget, as in
  Redis; deletes and reads go on. Each group records its share in its own
  state, so every replica refuses the same writes. Needs format level 14
  (`KYTHIRA.FORMAT UPGRADE 14`) (`doc/redis-gateway.md`, *Memory
  policies*; `.kiro/specs/redis-general-data-types/` task 47).

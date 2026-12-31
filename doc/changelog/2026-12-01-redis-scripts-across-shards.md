- **Redis scripts across shards.** With transactions on, a script whose
  keys live in several groups runs once on the front end inside a
  multi-Raft transaction and commits its writes together; the reply comes
  after the commit. With snapshot isolation built in it runs
  `serializable` and re-runs from the start when another writer changed a
  key it read, so concurrent scripts never lose an update. `SCRIPT KILL`
  now stops scripts running on the front end, leaving no writes
  (`.kiro/specs/redis-general-data-types/` task 27).

- **Redis `SELECT` takes databases 1-15.** On the in-memory store's
  data nodes, once the cluster is at format level 15 (`KYTHIRA.FORMAT
  UPGRADE 15`), each database is a key space of its own with its own
  Raft groups, founded when a client first selects it; commands run in
  the connection's database on every gateway. Transactions, `FLUSHALL`,
  `MOVE`, `SWAPDB` and the rest follow in task 44's later parts
  (`doc/redis-gateway.md`, *Databases*;
  `.kiro/specs/redis-general-data-types/` task 44).

- **Redis `SELECT`, `MOVE` and `COPY … DB` work inside `MULTI`.** `EXEC`
  runs every queued command, in whichever database a queued `SELECT`
  puts it, as one transaction, and leaves the connection in the last
  database selected. Also fixed: founding a database from another one,
  on a node serving both keyspaces, switched database 0 to the wrong
  host. The redis-py and go-redis database tests now run in the client
  suites (`doc/redis-gateway.md`, *Databases*;
  `.kiro/specs/redis-general-data-types/` task 44).

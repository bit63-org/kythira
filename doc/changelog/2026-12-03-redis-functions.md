- **Redis functions.** `FUNCTION LOAD|DELETE|LIST|FLUSH|DUMP|RESTORE|
  STATS|KILL`, `FCALL` and `FCALL_RO` work. Libraries live in the catalog
  group, so a library loaded on one node is callable on every node, and
  `FUNCTION LOAD` replies only once every node has it. `FCALL` runs where
  `EVAL` would: in its group's log when its keys share a group, as one
  transaction across groups, or on the front end when read-only or
  keyless; the log entry carries the library's code and the function's
  name, so replicas never read the catalog while applying it. `FUNCTION
  DUMP` uses Kythira's own payload rather than Redis's RDB encoding
  (`.kiro/specs/redis-general-data-types/` task 28). See
  `doc/redis-gateway.md`, "Functions".

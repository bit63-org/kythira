- **`CLIENT LIST` and `CLIENT KILL` span every gateway.** `CLIENT LIST`
  shows the connections of every gateway in the cluster, each line with
  Redis 7.4's fields, and `CLIENT KILL` (the old `ip:port` form and every
  filter) closes matching connections wherever they are; client ids are
  now unique across the cluster. `CLIENT INFO`, `UNBLOCK`, `REPLY`,
  `NO-EVICT`, `NO-TOUCH`, `GETREDIR`, `TRACKINGINFO`, `CACHING` and
  `HELP` answer as Redis does, and `CLIENT SETNAME` and `SETINFO` refuse
  names with spaces or control characters as Redis does
  (`.kiro/specs/redis-general-data-types/` task 45).

- **`MONITOR` streams every gateway's commands.** A monitor connection
  (admin role) sees a line for each command any gateway in the cluster
  runs, in Redis 7.4's format, with credentials redacted and admin
  commands hidden as Redis hides them; the monitoring connection may no
  longer touch keys until `RESET`, as in Redis. Commands that scripts
  call are not shown (`.kiro/specs/redis-general-data-types/` task 45).

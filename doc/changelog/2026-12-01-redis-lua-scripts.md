- **Redis Lua scripts.** `EVAL`, `EVALSHA`, `EVAL_RO`, `EVALSHA_RO` and
  `SCRIPT LOAD|EXISTS|FLUSH|KILL` work. A script whose keys all live in one
  group is logged as one `script` record carrying its body, and every
  replica runs it inside `apply()`, so it is atomic and replicas agree.
  Read-only and keyless scripts run on the front end, and a script inside
  `MULTI` joins the transaction. As in Redis Cluster, a script may touch
  only its declared keys; the random commands (`SPOP`, `SRANDMEMBER`,
  `HRANDFIELD`) are refused. A script that raises an error keeps its
  writes, as in Redis; one stopped by its instruction or memory budget
  keeps none. Logging a script needs `KYTHIRA.FORMAT UPGRADE 5`, the new
  format level; a build without Lua stays at level 4. On by default with
  `CONFIG_REDIS_GATEWAY_SCRIPTING` (`.kiro/specs/redis-general-data-types/`
  task 26). See `doc/redis-gateway.md`, "Scripts".

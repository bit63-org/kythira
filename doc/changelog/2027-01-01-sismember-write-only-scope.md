- **`SISMEMBER` no longer needs a read key scope.** A user whose ACL
  grants only write access to a key (`%W~pattern`) may now ask
  `SISMEMBER` of it, as Redis 7.2 and Valkey 8 allow: Redis's key
  specification marks it as looking at a key without reading its
  value, like `SCARD`. The gateway had refused it with `NOPERM`; the
  differential suite's ElastiCache access-string probes found the
  difference. `SMISMEMBER` still needs read access, as in Redis.

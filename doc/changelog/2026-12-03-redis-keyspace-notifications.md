- **Redis keyspace notifications.** `CONFIG SET|GET
  notify-keyspace-events` work with Redis's flag letters; the setting is
  stored in the catalog group so every node agrees, with
  `KYTHIRA_REDIS_NOTIFY_KEYSPACE_EVENTS` as the default before it holds
  one. The leader of a key's group raises Redis's events for each
  committed write, the sweep's `expired` and eviction's `evicted`, and
  publishes them on `__keyspace@0__:` and `__keyevent@0__:` to classic
  subscribers everywhere and, for a keyspace channel, to its shard
  subscribers directly. Off costs one flag check per write. `CONFIG` ships
  with this one parameter; scripts, cross-shard transactions and the `m`
  and `n` classes do not emit yet (`.kiro/specs/redis-general-data-types/`
  task 30). See `doc/redis-gateway.md`, "Keyspace notifications".

- **`KYTHIRA.RDB IMPORT` loads Redis and Valkey `dump.rdb` files.** Any
  RDB file Redis 7.x-8.x, Valkey 7.2-9.x, ElastiCache or MemoryDB writes
  can be imported into a Kythira cluster as a job, with `DB`, `PREFIX`,
  `ON-CONFLICT replace|skip|fail`, `DRYRUN`, `STRICT` and `WAIT`. Keys
  stream through the key writer in per-group batches; expired keys are
  skipped, keys Kythira cannot hold yet are named in the job's report,
  and an interrupted job resumes from its checkpoint. Files are read from
  `KYTHIRA_REDIS_MIGRATION_DIR`. See `doc/redis-gateway.md`, "Importing an
  RDB file".

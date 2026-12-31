- **Redis migration jobs and the key writer.** The groundwork the RDB
  import, replication and bulk copy share: a key writer that batches keys
  per Raft group (or across groups in one transaction) into one internal
  `KYTHIRA.LOAD` record per batch, reports every key it cannot write by
  name and reason, and checkpoints after each acknowledged batch; job
  records with fenced leases, so a stalled worker can never overwrite the
  progress of the one that took over; and `KYTHIRA.MIGRATE
  STATUS|PAUSE|RESUME|CANCEL`. See `doc/redis-gateway.md`, "Migration
  jobs".

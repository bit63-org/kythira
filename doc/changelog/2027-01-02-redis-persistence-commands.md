- **Redis `SAVE`, `BGSAVE`, `LASTSAVE` and `BGREWRITEAOF`.** The
  persistence commands snapshot and compact every Raft group on every
  node instead of writing a file, `LASTSAVE` answers the oldest
  replica's last snapshot, and `INFO persistence` reports the saves and
  rewrites (`doc/redis-gateway.md`, *Persistence commands*;
  `.kiro/specs/redis-general-data-types/` task 48).

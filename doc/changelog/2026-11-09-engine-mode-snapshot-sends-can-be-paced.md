- **Engine-mode snapshot sends can be paced.**
  `KYTHIRA_CACHE_SNAPSHOT_BYTES_PER_SEC` caps the snapshot bytes per second
  a gateway on engine storage sends to the followers it catches up, across
  all its shards (default unlimited). Other persistence modes refuse it.

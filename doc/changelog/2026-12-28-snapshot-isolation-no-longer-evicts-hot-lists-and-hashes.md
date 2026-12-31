- **Snapshot isolation no longer evicts hot lists and hashes.** Each
  plain write under snapshot isolation adds a version, and the versions
  wait up to ten minutes for garbage collection. The eviction budget
  counted every one of them at the collection's full size, so a shard
  holding a few megabytes of lists written often measured over the
  default gigabyte. Its leader then evicted every key it had seen
  written, on every pass, since a tombstone frees nothing before
  collection. The migration paths case that splits and merges the
  layers under replication found this on Podman: its 50 lists held 425
  entries against Redis's 2,168. The budget now counts each key's
  newest value. A cluster that replicates a primary no longer evicts
  at all, as a Redis replica does not.

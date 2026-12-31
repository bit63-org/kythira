- **The disk-backed build cache shows where its write time goes, and
  spends less CPU per byte** (GitHub issue 942). `INFO`'s `# Cache`
  section now splits a leader's `PUT` time into waiting on the client,
  waiting on `put_chunk` proposals and waiting on the `commit`. It also
  reports Raft log append and fsync time, per-shard log, commit, apply
  and pending-proposal figures, and `cache_write_amplification`: the
  process's own bytes written per byte the chunk store wrote. That ratio
  is about 2 in steady state, since every chunk is written to the log and
  then to the store. A container's block-I/O counters can count a write
  once per RAID member and report 6x instead. A profile of a three-node
  write run turned up three wastes, now fixed. CRC-32 ran one table
  lookup per byte; it now folds eight bytes at a time (339 MB/s to
  1.8 GB/s, with identical results, so nothing on disk changes). The
  Beast and cpp-httplib Raft transports copied every request and response
  body with a `push_back` per byte, which was 7% of a node's CPU. And each
  AppendEntries copied its 4 MiB entries into the retry lambda, its
  continuation and the reply handler for every follower. The cache-cluster
  test gains a `matrix` client mode and a `write_throughput_matrix`
  scenario. It measures aggregate `PUT` throughput for 1, 4, 16 and 32
  writers of 64 KiB and 2 MiB objects, and 1 and 4 writers of 256 MiB
  objects, and checks each node's write amplification.

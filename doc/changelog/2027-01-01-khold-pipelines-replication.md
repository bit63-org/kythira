- **khold pipelines replication.** `khold_node` keeps up to two
  AppendEntries batches in flight to each follower
  (`KYTHIRA_KHOLD_APPENDS_IN_FLIGHT`, default 2; 1 is the old
  behaviour), using the Raft core's new pipelining. Loopback rows by
  window are in `services/khold/doc/measurements.md`: 4 KiB writes are
  level, 1 MiB writes gain within the host's noise, and a window of 8
  loses, which is why the default is 2.

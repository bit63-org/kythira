- **A persistent follower installs a snapshot sent as files.** A format-1
  InstallSnapshot is staged chunk by chunk in
  `raft_configuration::_snapshot_staging_directory`, each file is fsynced
  and checked against the manifest's SHA-256, and the state machine
  ingests the result. A newer transfer replaces an older one, leftovers
  are deleted at start, and every refusal now carries a reason code
  (`format_mismatch`, `manifest_invalid`, `disk_space`, `checksum`,
  `io_error`, and format 0's `stale_term`, `stale_snapshot`,
  `offset_mismatch`, `missing_first_chunk`).

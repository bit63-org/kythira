- **The volume master's decisions reach the storage servers.** Replica
  configs and volume operations go into each member server's outbox,
  signed with the controller key; volume keys go sealed by KMS to the
  attaching host. A primary's status report travels from the node that
  holds its link to the volume group's leader, and the lease grant comes
  straight back on that link without being written to Raft. The leader
  grants only while it holds the Raft leader lease. Operators add a
  server's hold role with the admin call `AddStorageServer`, after which
  `CreateVolume` places replicas.

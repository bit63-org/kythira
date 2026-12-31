- **The host binaries build over either node id kind, and learn their own
  id from instance metadata.** `include/raft/self_node_id.hpp` (bounded,
  opt-in metadata lookups for five clouds), `include/raft/host_node_id.hpp`
  and the `KYTHIRA_NODE_ID_KIND` Kconfig choice; `multi_raft_node`'s
  control server writes textual ids as JSON strings. Spec
  `cloud-composite-node-ids` task 8.

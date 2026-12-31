- **`ca_cluster_node`** (`cmd/ca_cluster_node/`): a Raft-replicated CA —
  `ca_state_machine` records bootstrap/issuance/revocation as a deterministic
  replicated ledger; the leader reconstructs a `certificate_authority` via
  `from_existing()` and replays the ledger on every election; a `noop`
  command is submitted immediately on election so previous-term entries
  commit retroactively (Raft §5.4.2/Figure 8). Multi-node test coverage
  drives real 3-process clusters over subprocesses, including leader
  failover and restarted-follower recovery. Packaged for 3-AZ AWS deployment
  (systemd unit, ECS task definitions, `docker/ca_cluster_node/`).

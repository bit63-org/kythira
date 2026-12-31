- **Peer-to-peer log replication and TCP gossip transport implemented**: lands
  both `.kiro/specs/peer2peer-log-replication/` (the abstract catch-up
  mechanism) and `.kiro/specs/peer2peer-gossip-transport/` (a real network
  transport for it), since the gossip spec couldn't compile or be exercised
  without its foundation and neither had been started. Previously, log
  replication in `node<Types>` was a strict star topology — only the leader
  could supply missing entries, so its own CPU/bandwidth capped how fast a
  cluster converged when many members fell behind at once (rolling restart,
  healed partition, bursty joins).
  - New opt-in `peer2peer_replicator` concept
    (`include/raft/peer2peer_replication.hpp`), mirroring `peer_discovery`'s
    shape: a `no_op_peer2peer_replicator` default guarantees zero behavioral
    change for any `Types` bundle that doesn't opt in, and
    `static_peer2peer_replicator` is an in-memory reference/test
    implementation.
  - New `fetch_log_entries_request`/`response` RPC pair (`types.hpp`) plus
    optional `network_client_with_log_fetch`/`network_server_with_log_fetch`
    extension concepts (`network.hpp`), wired into `json_serializer.hpp` and
    `simulator_network.hpp` exactly like the existing `ClusterJoin`/
    `ClusterLeave` optional extensions.
  - `raft.hpp`: extracted `append_entries_with_consistency_check()` from
    `handle_append_entries()`'s Rules 3–5 so the peer-to-peer fetch path
    reuses the exact same conflict/truncation guarantees as leader-driven
    replication — a bad or stale source peer can only cause wasted local
    work, never a committed entry being lost or altered.
  - A replicator's peer set now tracks `cluster_members()` automatically via
    `sync_peer2peer_membership()`, wired into every `_configuration`
    mutation site (including `set_cluster_configuration()`, which the
    peer2peer-log-replication spec's own design doc had missed because it
    mutates `_configuration`'s fields in place rather than via a single
    assignment) — never separately configured.
  - `maybe_gossip_progress()`/`maybe_catch_up_from_peer()` piggyback on
    `check_election_timeout()` (called unconditionally for every node state
    by every existing binary's external timer loop) since this codebase has
    no dedicated maintenance-thread tick.
  - **`tcp_gossip_peer2peer_replicator`** (`include/raft/tcp_gossip_transport.hpp`,
    583 lines): a real anti-entropy gossip implementation (randomized
    push-pull digest exchange, Cassandra/Dynamo-style — not SWIM, since
    Raft's own election timeouts already cover liveness detection),
    self-contained TCP listener plus background gossip thread, entirely
    independent of whatever `network_client_type`/`network_server_type` the
    owning node uses for Raft RPCs. Starts its background threads lazily via
    an explicit `start()`/`stop()` pair (detected structurally via
    `if constexpr (requires {...})`) rather than in the constructor, since
    `node_config<Types>` holds `peer2peer_replicator_type` by value and
    `node<Types>`'s constructor moves it once — moving an object after its
    background threads have captured `this` would dangle.
  - 6 new test files (concept/no-op/static unit tests, an end-to-end
    property suite proving a joining node converges via a peer while
    excluded from ever reaching the leader, a `remove_server()`-revokes-
    eligibility test, a no-op-vs-undeclared parity test, pure-logic
    merge/prune/wire unit tests for the gossip transport, a real-TCP
    single-process integration test, and a mixed-transport property suite —
    real gossip sockets, simulated Raft RPCs — covering catch-up
    convergence, freshness expiry, and membership-removal). Full existing
    regression suite verified green alongside them.

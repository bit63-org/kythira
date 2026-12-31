- **`dns-peer-discovery` spec complete — final two tasks
  (`rfc6763_peer_discovery`, `rfc6763_ldns_peer_discovery`)**: the last two of
  the spec's five DNS-based `peer_discovery` implementations.
  `rfc6763_peer_discovery` provides `find_peers` only, via a single RFC 6763
  SRV query at the cluster-level service name (mirrors
  `rfc1035_peer_discovery`'s partial-implementation shape, including a no-op
  `register_node` stub and fiu fault-injection hooks). `rfc6763_ldns_peer_discovery`
  is the full implementation: registers PTR + instance SRV + cluster-level
  SRV in one RFC 2136 UPDATE to the cluster zone, plus a domain-level SRV in
  a second UPDATE to the domain zone, and delegates `find_peers` to the
  embedded `rfc6763_peer_discovery` with self-filtering. Registration state
  is committed to member variables only after both UPDATEs succeed —
  mirroring `rfc2136_ldns_discovery`'s existing invariant — after an eager
  first draft left the destructor's `deregister_self()` attempting a real
  network DELETE with no configurable resolver timeout following a
  partially-failed registration, hanging a chaos test past its timeout.
  DELETE updates always target RFC 2136 §2.5.4 delete-specific-RR (exact
  owner/type/rdata) rather than deleting the whole RRset, so removing one
  node's PTR/cluster-level-SRV entry never disturbs other live nodes sharing
  the same RRset. Added matching unit and chaos test suites to the existing
  `dns_peer_discovery_unit_test`/`dns_peer_discovery_chaos_test` binaries
  (one new case specifically to exercise the real, fault-free
  `send_pkt`/`make_resolver` network-failure path, needed to keep the
  project's function-coverage ratchet from regressing — every other
  `register_node` test short-circuits via fiu faults before
  `make_resolver()` is ever called); verified the project builds clean with
  and without libldns present. `.kiro/specs/dns-peer-discovery/` is now
  fully complete (all 6 tasks, including the out-of-scope
  `rfc2136_dns_sd_discovery` addition); PR #55.

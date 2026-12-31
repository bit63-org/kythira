- **`rfc2136_dns_sd_discovery` implemented** (`include/raft/rfc2136_dns_sd_discovery.hpp`,
  500 lines): DNS-SD peer discovery over unicast DNS via RFC 2136 dynamic update. Registers
  PTR, SRV, and TXT records per node under a configured service domain. A background fresher
  thread renews the TXT record's `fresh_until=<epoch>` field every
  `freshness_interval / 2` so that peers from crashed nodes (whose destructor never
  runs) are automatically filtered out by `find_peers`. `register_node` returns a
  `folly::Future<void>` that resolves once the UPDATE is acknowledged. Destructor sends
  a DELETE UPDATE best-effort. Fault injection points: `raft/dns/rfc2136/dns_sd/update`
  (throws) and `.../update/noop` (silent pass-through).

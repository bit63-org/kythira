- **Unit and chaos tests for `rfc2136_dns_sd_discovery`** added to
  `tests/dns_peer_discovery_unit_test.cpp` (now 21 total cases across 3 suites) and
  `tests/chaos/dns_peer_discovery_chaos_test.cpp` (now 17 total cases across 3 suites).
  The `rfc2136_dns_sd_suite` covers: register resolves future, find_peers returns peers,
  deregister on dtor, freshness filtering. The `rfc2136_dns_sd_chaos_suite` covers:
  register throws on fault, dtor silent when deregister faulted, find_peers returns
  empty on fault, noop fault lets register succeed.

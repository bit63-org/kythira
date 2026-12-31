- **DNS-SD discovery Docker scenario test** (`tests/docker_chaos/dns_sd_discovery_test.cpp`,
  3 cases): `all_nodes_healthy`, `all_nodes_discover_peers`,
  `dead_node_absent_after_freshness_expiry`. Runs via `docker-dns-sd-discovery-tests`
  CMake target using `docker/dns-sd-discovery-compose.yml` (BIND9 + 3
  `dns_sd_discovery_node` containers). The `dead_node_absent_after_freshness_expiry`
  case kills node1 with SIGKILL and waits 25 s for the 20 s freshness interval to
  expire, then verifies the dead node is no longer reported by the surviving nodes.

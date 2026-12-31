- **DNS discovery Docker scenario test** (`tests/docker_chaos/dns_discovery_test.cpp`,
  3 cases): `all_nodes_healthy`, `all_nodes_discover_peers`,
  `stopped_node_absent_after_deregister`. Runs via `docker-dns-discovery-tests` CMake
  target using `docker/dns-discovery-compose.yml` (BIND9 + 3 `dns_discovery_node`
  containers).

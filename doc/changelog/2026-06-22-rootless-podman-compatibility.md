- **Rootless Podman compatibility**: `docker/dns-discovery-compose.yml` and
  `docker/dns-sd-discovery-compose.yml` no longer assign static IPs to BIND9
  (`ipv4_address` was silently ignored by rootless Podman). `DNS_SERVER` is now the
  compose service name (`"dns-test-bind9"`, `"dns-sd-test-bind9"`). Both node
  binaries (`cmd/dns_discovery_node`, `cmd/dns_sd_discovery_node`) resolve the
  service name to an IP via `getaddrinfo(AF_INET)` before handing it to ldns, which
  only accepts IP literals.

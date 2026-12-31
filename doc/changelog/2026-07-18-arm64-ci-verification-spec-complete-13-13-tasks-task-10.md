- **`arm64-ci-verification` spec complete (13/13 tasks) — Task 10
  (Docker images on arm64) finished via 5 real `workflow_dispatch` runs of
  `.github/workflows/arm64-docker-smoke-test.yml` on a native
  `ubuntu-24.04-arm` GitHub-hosted runner**, plus a real, arm64-specific
  memory-corruption bug found and fixed along the way. `chaos_node` and
  `poco_discovery_node` fail to build on arm64 for two already-tracked,
  non-arm64-specific reasons (folly not apt-installable in
  `docker/chaos_node/Dockerfile`'s builder stage; `POCO_DNSSD_FOUND`
  correctly staying `FALSE` on `arm64-linux` since PocoDNSSD's static
  archives are only manually built for `x64-linux`). `dns_discovery_node`,
  `dns_sd_discovery_node`, and `bind9` all build and run correctly on
  arm64. The workflow itself needed `continue-on-error: true` added to
  every scenario-test step across four follow-up commits, since none of
  the five originally had it and the first failure (`chaos_node`) was
  silently skipping every step after it — including the independent
  images this task actually needed data on.

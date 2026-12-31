- **Engine storage survives SIGKILL, checked against a linearizability
  checker.** `docker-engine-chaos-tests` runs three gateway replicas on
  RocksDB under a read and write load and SIGKILLs them, one at a time,
  two at once and all three, starting each again from its volume. The
  history must pass the WGL checker on every key. A second case cuts off
  and kills a lagging replica in the middle of a snapshot transfer; it
  must still catch up. Both run under Docker and rootless Podman in
  `redis-module.yml`'s new `engine-containers` job.

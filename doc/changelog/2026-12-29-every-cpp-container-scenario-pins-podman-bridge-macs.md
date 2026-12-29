- **Every C++ container scenario pins Podman's bridge MACs too.** The
  shared harness (`tests/docker_chaos/os_faults.hpp`) now freezes each
  Podman network bridge's MAC after any command that starts containers,
  so the Kinesis, Redis, SNS, quorum healing and other Podman scenarios
  no longer lose DNS for seconds when a node is killed, restarted or
  added. That outage is the same one the DynamoDB scripts had, and it
  likely caused earlier Podman-only "aardvark-dns stall" failures.

- **The Kinesis destination, the ledger client and `kythira-iam` keep
  their deadlines.** Their blocking HTTP clients used synchronous Beast
  calls, which ignore `tcp_stream::expires_after()`: a dial to a peer
  restarted at a new address (rootless Podman) waited out the kernel's
  SYN retries, about 127 s, and a peer that accepted but never answered
  held the call forever. The DynamoDB Kinesis destination and
  global-table replication POST, the ledger client's transport and the
  IAM admin CLI now run every step under the deadline through
  `raft/beast_deadline.hpp`, as the HSM's clients and the DynamoDB
  forward link already do, and resolve names through the bounded
  resolver. `kythira-iam` gains `--timeout-secs` (default 30) for its
  per-request deadline.

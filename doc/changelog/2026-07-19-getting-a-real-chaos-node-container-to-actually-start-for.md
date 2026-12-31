- Getting a real `chaos_node` container to actually start for the
  first time immediately surfaced two bugs that had simply never been
  reachable before:
  - `cmd/chaos_node/http_control.hpp`'s `/command` handler built its
    command bytes as free-form text (`"PUT key value\n"`), but
    `tcp_raft_types::state_machine_type`
    (`test_key_value_state_machine`, `include/raft/test_state_machine.hpp`)
    parses commands as a fixed binary layout —
    `[command_type:1][key_length:4][key][value_length:4][value]`,
    read via `memcpy` at fixed offsets — so every real command was
    rejected with a nonsense "key length exceeds command size" error.
    Fixed by building the actual expected byte layout.
  - `tests/docker_chaos/fault_control.hpp`'s `send_fiu_cmd_raw()` used
    `inet_pton()` to resolve its `host` argument, which only parses
    numeric IPv4 literals and never resolves hostnames — but
    `ChaosNode::enable_fault()` (`harness.hpp`) always calls it with
    the literal string `"localhost"`, so any fault-injection test
    using `fiu_rc_tcp` always failed with "bad host address:
    localhost". Fixed by resolving via `getaddrinfo()` instead.
  - Both bugs have existed since these files were written; nothing had
    ever exercised these exact code paths end to end before, since
    `chaos_node`'s Docker image could never build until this fix.

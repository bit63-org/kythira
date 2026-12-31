- **A peer known on one port is found on another.** The bounded resolver
  answers a name with nothing usable for one port from what it knows
  about the same host on another port: the address another port's lookup
  returned, or the one the peer's RPCs came from. A Redis gateway's Raft
  port and client port share a name, and under rootless Podman a leader
  went 5 s without resolving a subscriber gateway's name for its first
  sharded pub/sub delivery while its Raft traffic to that host carried on,
  so both subscribers lost the messages.

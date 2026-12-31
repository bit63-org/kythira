- **A Kinesis gateway can run apart from the front end.**
  `KINESIS_ROLES=gateway` with `KINESIS_FRONT_ENDS` runs a gateway that
  terminates client connections, checks request framing and SigV4, and
  hands each call to a front end on another node, which authorizes and
  executes it. A shard's reads and an account's control-plane calls
  always go to the same front end, so AWS's per-shard and per-account
  limits still hold with several front ends. SubscribeToShard, the Lease
  API and /metrics work through the gateway, and on SIGTERM it drains:
  it stops accepting connections, ends event streams with the error
  clients resubscribe on, and lets calls in flight finish. Every node with
  the front-end role serves gateways, so gateways can be put in front of
  an existing cluster and taken away again
  (`.kiro/specs/kinesis-independent-layers/` task 8).

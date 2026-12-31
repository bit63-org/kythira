- **Daemons and kythira_node compile each module stack once.** A
  service daemon that serves the CBOR wire runs its module on
  `standalone_host<cbor_wire>`, which is the same type as
  `service_node::kythira_node_host`, so the daemon's `main.cpp` and the
  module's registrar each instantiated and optimized the whole module.
  Redis, IAM, Kinesis, SNS, metal and SQS now build that instantiation
  once, in a pooled `OBJECT` library both link, and their `main.cpp` and
  registrar compile outside the one-at-a-time `heavy_tu` pool. On a cold
  clang++-18 build that takes about 21 minutes out of the pool's serial
  chain; IAM's daemon alone went from 375 s to 71 s plus a 290 s shared
  stack. DynamoDB, ledger and S3 daemons speak the JSON wire, so theirs
  differ and stay as they are
  (`.kiro/specs/heavy-translation-unit-split/` tasks 3 and 4).

- **Every service's read barrier skips the state copy.** khold, DynamoDB,
  KMS, CloudHSM, S3 and the ledger took their leader read barriers with
  Raft `read_state` and threw the result away; they now call
  `read_barrier`. For khold this was a real cost: its stripe groups are
  byte-buffer state machines, so every guest read serialized the group's
  layout under the node's mutex and the group's own lock (426 copies in
  one quiet `khold_sim` run, none now). The other five run persistent
  state machines, whose `read_state` already returned nothing, so for them
  this only says what the call is for and keeps a future byte-buffer
  engine from paying for it.

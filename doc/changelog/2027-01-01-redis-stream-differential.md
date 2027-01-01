- **Redis streams are checked against Redis and Valkey.** The differential
  harness (generator version 5) now writes, reads, trims and inspects
  streams and replays the recordings against Kythira, and the client-suite
  run adds redis-py's and go-redis's stream tests, raising its cluster to
  format level 9. `XINFO STREAM`'s radix-tree counts describe Kythira's
  128-entry chunks, so the harness does not compare them (D13).

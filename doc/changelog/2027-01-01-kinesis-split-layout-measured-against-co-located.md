- **The four-way split Kinesis layout is measured against co-located
  nodes.** `services/kinesis/doc/throughput.md` has the new row: on one
  shared-disk sandbox the split adds about 2 ms to `PutRecord` and
  `GetRecords` at p50 and p99, and one group held 16 hot shards at the
  write limit behind it, against 8 for co-located nodes. Keep sizing
  groups by the co-located figure until separate-disk runs confirm it.

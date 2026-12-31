- **`raft_object_backup` backs up, verifies and restores an upgraded
  bucket.** `create` reads the term and the vote from the combined
  `<prefix>/term` record and ignores the `retired` vote slot beside it. The
  manifest then says `format_version` 2. A bucket on the default layout still
  gets `format_version` 1 and the same manifest, byte for byte, as before. An
  older copy of the tool refuses an upgraded bucket at `create`, and refuses a
  version 2 backup at `verify` and so at both restores, without writing
  anything; back up and restore an upgraded bucket with this build's tool or a
  later one. No flag changed. The engine and the tool now share one parser
  for the record (object-store-batched-layout task 5).

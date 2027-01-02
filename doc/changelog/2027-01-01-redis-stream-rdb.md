- **Redis streams go through `DUMP`, `RESTORE` and RDB files.** Kythira
  reads the stream types Redis 5.0 to 8.4 and Valkey 7.2 to 9.0 write, and
  writes streams the way they do (without LZF, byte for byte), so RDB
  imports, key copies, the verifier and `MIGRATE` carry streams too. A
  stream with consumer groups is still refused by type until consumer
  groups ship.

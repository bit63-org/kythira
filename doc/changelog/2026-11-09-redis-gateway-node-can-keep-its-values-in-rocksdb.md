- **redis_gateway_node can keep its values in RocksDB.** A build with
  `CONFIG_REDIS_GATEWAY_ENGINE=y` accepts `KYTHIRA_CACHE_PERSISTENCE=engine`.
  Each node then keeps one RocksDB database under its data directory, a
  restart reloads nothing, and a lagging follower is caught up by streaming
  checkpoint files. The disk budget and free-space floors work as in file
  mode. Transactions work in this mode too.

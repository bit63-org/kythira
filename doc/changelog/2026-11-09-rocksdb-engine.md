- **RocksDB engine.** `rocksdb_kv_engine` keeps persistent groups' state
  in one RocksDB database per node. It is opt-in: Kconfig
  `ENGINE_ROCKSDB` and the vcpkg feature `rocksdb`, both off by default,
  and a build without them never sees a RocksDB header. A 1 GB group
  catches up a lagging follower with less than 64 MB of memory growth.

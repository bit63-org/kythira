- **Two more Redis tests share the gateway instantiation.**
  `redis_gateway_integration_test` and `redis_script_test` defined the
  same host types as the shared `fabric_redis_kv` and `fabric_redis_txn`
  test bundles and now link their one compiled copy; locally the
  integration test's compile fell from 219 s to 137 s (task 5, complete).

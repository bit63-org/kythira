- **Redis JSON for clients that probe for the module.** `INFO modules`
  lists `ReJSON` as Redis 8.0.6 does when the build serves JSON, and the
  client suites run redis-py's `tests/test_json.py` (RESP2 and RESP3) and
  go-redis's JSON specs at format level 16 (`doc/redis-gateway.md`,
  *JSON*; `.kiro/specs/redis-general-data-types/` task 49).

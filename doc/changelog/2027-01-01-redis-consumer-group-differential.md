- **Redis consumer groups are checked against Redis, Valkey and client
  libraries.** The differential generator (version 6) runs whole consumer
  rounds on their own streams, and redis-py's 18 and go-redis's 13
  consumer-group tests run at format level 10. The checks found two bugs,
  now fixed: `XGROUP` let a user with only read access to a key create,
  move or destroy its groups, and `MGET` answered an empty string, not
  nil, for a key holding a collection.

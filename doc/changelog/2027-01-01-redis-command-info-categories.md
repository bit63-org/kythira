- **`COMMAND INFO` names every ACL category, in Redis's order.** Sorted
  set, geo, stream, bitmap and HyperLogLog commands now list `@sortedset`,
  `@geo`, `@stream`, `@bitmap` and `@hyperloglog`, and every command lists
  its categories in the order Redis uses (`@pubsub` before `@fast`, for
  example). `ACL GETUSER` also names `+@bitmap` and `+@hyperloglog`
  rules.

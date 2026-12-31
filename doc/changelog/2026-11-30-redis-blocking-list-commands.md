- **Redis blocking list commands.** `BLPOP`, `BRPOP`, `BLMOVE`,
  `BRPOPLPUSH` and `BLMPOP` work, with Redis's timeouts. A client that
  finds its lists empty is parked; its front end watches the keys at their
  groups' leaders, which wake it on a push, and clients on one front end
  are served in arrival order. A leader change re-registers the watches
  and retries the pop, so a push is never lost (tested by cutting off a
  group's leader with six clients blocked). Inside `MULTI` they do not
  block. A gateway without a front end parks its clients itself and
  tries at its front end every 100 ms (task 24b). On by default with
  `CONFIG_REDIS_GATEWAY_BLOCKING`
  (`.kiro/specs/redis-general-data-types/` task 24). See
  `doc/redis-gateway.md`, "Blocking list commands".

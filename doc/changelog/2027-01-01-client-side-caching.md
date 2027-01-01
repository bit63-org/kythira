- **Redis client-side caching.** `CLIENT TRACKING` works, with
  `REDIRECT`, `BCAST` prefixes, `OPTIN`, `OPTOUT` and `NOLOOP`, and
  `CLIENT CACHING`, `GETREDIR` and `TRACKINGINFO` answer as Redis 7.4
  does. A connection hears of writes to the keys it read from whichever
  gateway made them, as RESP3 pushes or a RESP2 redirect's
  `__redis__:invalidate` messages. A group's leader change invalidates
  every key read on it, so a cache never keeps a stale entry silently;
  clients see a few more invalidations than Redis sends around a
  failover (`doc/redis-gateway.md`, *Client-side caching*;
  `.kiro/specs/redis-general-data-types/` task 46).
